"""OAuth 2.1 authorization server for MCP clients such as the Claude connector.

Flow (authorization code + PKCE, public clients):
  1. Client discovers metadata at /.well-known/oauth-authorization-server
  2. Client registers itself:          POST /api/oauth/register
  3. User is sent to the web app:       {PUBLIC_BASE_URL}/oauth/authorize?...
     The page logs the user in (normal app login, incl. Google) and shows Allow / Deny.
     Allow calls                        POST /api/oauth/approve  (with the user's JWT)
     which returns the client's redirect URL carrying a one-time code.
  4. Client exchanges the code:         POST /api/oauth/token  (grant_type=authorization_code)
  5. Client refreshes silently:         POST /api/oauth/token  (grant_type=refresh_token)

Access tokens are the backend's normal JWTs (create_access_token), so they work on every
/api endpoint. Refresh tokens are opaque random strings, stored only as SHA-256 hashes,
rotated on every use, valid MCP_REFRESH_TOKEN_DAYS (default 60). Reusing an already
rotated refresh token revokes that whole login (theft detection).
"""
import base64
import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from urllib.parse import urlencode, urlparse

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .auth import create_access_token, get_current_active_user
from .database import get_pool
from .logger import get_logger
from .models import UserInDB

logger = get_logger(__name__)
router = APIRouter()

MCP_ACCESS_TOKEN_MINUTES = int(os.getenv("MCP_ACCESS_TOKEN_MINUTES", "60"))
MCP_REFRESH_TOKEN_DAYS = int(os.getenv("MCP_REFRESH_TOKEN_DAYS", "60"))
CODE_TTL_SECONDS = 600
SCOPE = "notes"


def _base_url() -> str:
    """Public origin of the app, e.g. https://note-fusion.forgebase.duckdns.org"""
    return (os.getenv("PUBLIC_BASE_URL") or os.getenv("FRONTEND_URL") or "http://localhost:5173").rstrip("/")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    # RFC 6749 §5.2 error format; no-store as required for token responses.
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _valid_redirect_uri(uri: str) -> bool:
    """https anywhere, or http only on loopback (native/dev clients)."""
    try:
        p = urlparse(uri)
    except ValueError:
        return False
    if p.fragment:
        return False
    if p.scheme == "https" and p.netloc:
        return True
    return p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1", "::1")


# ── Discovery ─────────────────────────────────────────────────────────────────

def _metadata() -> dict:
    base = _base_url()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/api/oauth/token",
        "registration_endpoint": f"{base}/api/oauth/register",
        "revocation_endpoint": f"{base}/api/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
    }


@router.get("/.well-known/oauth-authorization-server", include_in_schema=False)
@router.get("/api/.well-known/oauth-authorization-server", include_in_schema=False)
async def authorization_server_metadata():
    return _metadata()


# ── Dynamic client registration (RFC 7591) ───────────────────────────────────

class ClientRegistration(BaseModel):
    redirect_uris: List[str] = Field(..., min_length=1)
    client_name: Optional[str] = None
    grant_types: Optional[List[str]] = None
    response_types: Optional[List[str]] = None
    token_endpoint_auth_method: Optional[str] = None
    scope: Optional[str] = None


@router.post("/api/oauth/register", status_code=201)
async def register_client(reg: ClientRegistration):
    bad = [u for u in reg.redirect_uris if not _valid_redirect_uri(u)]
    if bad:
        return _oauth_error("invalid_redirect_uri", f"Redirect URIs must be https (or http on localhost): {bad}")
    if reg.token_endpoint_auth_method not in (None, "none"):
        return _oauth_error("invalid_client_metadata", "Only public clients (token_endpoint_auth_method=none) are supported")

    client_id = "nfc_" + secrets.token_urlsafe(24)
    name = (reg.client_name or "MCP client").strip()[:100]
    await get_pool().execute(
        "INSERT INTO oauth_clients (client_id, client_name, redirect_uris) VALUES ($1, $2, $3)",
        client_id, name, reg.redirect_uris,
    )
    logger.info(f"🔑 OAuth client registered: {name} ({client_id})")
    return {
        "client_id": client_id,
        "client_name": name,
        "redirect_uris": reg.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": SCOPE,
        "client_id_issued_at": int(_now().timestamp()),
    }


async def _get_client(client_id: str):
    return await get_pool().fetchrow("SELECT * FROM oauth_clients WHERE client_id = $1", client_id)


# ── Authorization (consent page lives in the web app) ─────────────────────────

@router.get("/api/oauth/client")
async def client_info(client_id: str, redirect_uri: str):
    """Used by the consent page to show which app is asking, and to validate the request
    before the user is asked anything. Never redirect to an unregistered URI."""
    client = await _get_client(client_id)
    if not client:
        raise HTTPException(status_code=400, detail="Unknown client")
    if redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Redirect URI is not registered for this client")
    return {"client_id": client_id, "client_name": client["client_name"], "redirect_host": urlparse(redirect_uri).netloc}


class ApproveRequest(BaseModel):
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str = "S256"
    state: Optional[str] = None
    scope: Optional[str] = None
    resource: Optional[str] = None
    approved: bool = True


@router.post("/api/oauth/approve")
async def approve(req: ApproveRequest, current_user: UserInDB = Depends(get_current_active_user)):
    """The logged-in user allowed (or denied) the client. Returns where to send the browser."""
    client = await _get_client(req.client_id)
    if not client or req.redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Invalid client or redirect URI")

    def redirect(params: dict) -> dict:
        if req.state is not None:
            params["state"] = req.state
        sep = "&" if urlparse(req.redirect_uri).query else "?"
        return {"redirect_to": f"{req.redirect_uri}{sep}{urlencode(params)}"}

    if not req.approved:
        return redirect({"error": "access_denied", "error_description": "The user denied access"})
    if req.code_challenge_method != "S256" or not (43 <= len(req.code_challenge) <= 128):
        return redirect({"error": "invalid_request", "error_description": "PKCE with S256 is required"})

    code = secrets.token_urlsafe(32)
    await get_pool().execute(
        """
        INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at)
        VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, $8)
        """,
        _hash(code), req.client_id, current_user.id, req.redirect_uri, req.code_challenge,
        SCOPE, req.resource, _now() + timedelta(seconds=CODE_TTL_SECONDS),
    )
    logger.info(f"✅ OAuth: {current_user.email} approved {client['client_name']}")
    return redirect({"code": code})


# ── Token endpoint ────────────────────────────────────────────────────────────

async def _issue_tokens(conn, *, user_id: str, client_id: str, resource: Optional[str],
                        family_id: Optional[uuid.UUID] = None) -> dict:
    user = await conn.fetchrow("SELECT email, is_active FROM users WHERE id = $1::uuid", user_id)
    if not user or user["is_active"] is False:
        raise PermissionError("user inactive")
    access = create_access_token(
        data={"sub": user["email"], "azp": client_id},
        expires_delta=timedelta(minutes=MCP_ACCESS_TOKEN_MINUTES),
    )
    refresh = "nfr_" + secrets.token_urlsafe(40)
    await conn.execute(
        """
        INSERT INTO oauth_refresh_tokens (token_hash, family_id, client_id, user_id, scope, resource, expires_at)
        VALUES ($1, $2, $3, $4::uuid, $5, $6, $7)
        """,
        _hash(refresh), family_id or uuid.uuid4(), client_id, user_id, SCOPE, resource,
        _now() + timedelta(days=MCP_REFRESH_TOKEN_DAYS),
    )
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": MCP_ACCESS_TOKEN_MINUTES * 60,
        "refresh_token": refresh,
        "scope": SCOPE,
    }


def _token_response(body: dict) -> JSONResponse:
    return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@router.post("/api/oauth/token")
async def token(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    resource: Optional[str] = Form(None),
):
    pool = get_pool()
    if not await _get_client(client_id):
        return _oauth_error("invalid_client", "Unknown client", 401)

    if grant_type == "authorization_code":
        if not (code and redirect_uri and code_verifier):
            return _oauth_error("invalid_request", "code, redirect_uri and code_verifier are required")
        async with pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT * FROM oauth_codes WHERE code_hash = $1 FOR UPDATE", _hash(code)
                )
                if not row or row["client_id"] != client_id:
                    return _oauth_error("invalid_grant", "Invalid authorization code")
                if row["used_at"] is not None:
                    # Code replay: kill every token issued from it to this client/user.
                    await conn.execute(
                        "UPDATE oauth_refresh_tokens SET revoked_at = now() "
                        "WHERE client_id = $1 AND user_id = $2 AND created_at >= $3 AND revoked_at IS NULL",
                        client_id, row["user_id"], row["expires_at"] - timedelta(seconds=CODE_TTL_SECONDS),
                    )
                    return _oauth_error("invalid_grant", "Authorization code already used")
                if row["expires_at"] < _now():
                    return _oauth_error("invalid_grant", "Authorization code expired")
                if row["redirect_uri"] != redirect_uri:
                    return _oauth_error("invalid_grant", "redirect_uri does not match")
                challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
                if not secrets.compare_digest(challenge, row["code_challenge"]):
                    return _oauth_error("invalid_grant", "PKCE verification failed")
                await conn.execute("UPDATE oauth_codes SET used_at = now() WHERE code_hash = $1", row["code_hash"])
                try:
                    body = await _issue_tokens(conn, user_id=str(row["user_id"]), client_id=client_id,
                                               resource=row["resource"] or resource)
                except PermissionError:
                    return _oauth_error("invalid_grant", "User is not active")
        logger.info(f"🎟️ OAuth tokens issued to {client_id}")
        return _token_response(body)

    if grant_type == "refresh_token":
        if not refresh_token:
            return _oauth_error("invalid_request", "refresh_token is required")
        async with pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT * FROM oauth_refresh_tokens WHERE token_hash = $1 FOR UPDATE", _hash(refresh_token)
                )
                if not row or row["client_id"] != client_id:
                    return _oauth_error("invalid_grant", "Invalid refresh token")
                if row["revoked_at"] is not None:
                    return _oauth_error("invalid_grant", "Refresh token revoked")
                if row["rotated_at"] is not None:
                    # Reuse of an old token = likely stolen. Revoke the whole login.
                    await conn.execute(
                        "UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL",
                        row["family_id"],
                    )
                    logger.warning(f"🚨 OAuth refresh token reuse for client {client_id}; family revoked")
                    return _oauth_error("invalid_grant", "Refresh token already used")
                if row["expires_at"] < _now():
                    return _oauth_error("invalid_grant", "Refresh token expired")
                await conn.execute(
                    "UPDATE oauth_refresh_tokens SET rotated_at = now() WHERE token_hash = $1", row["token_hash"]
                )
                try:
                    body = await _issue_tokens(conn, user_id=str(row["user_id"]), client_id=client_id,
                                               resource=row["resource"], family_id=row["family_id"])
                except PermissionError:
                    return _oauth_error("invalid_grant", "User is not active")
        return _token_response(body)

    return _oauth_error("unsupported_grant_type", f"Unsupported grant_type: {grant_type}")


@router.post("/api/oauth/revoke")
async def revoke(token: str = Form(...), client_id: Optional[str] = Form(None)):
    """RFC 7009: always 200, even for unknown tokens. Revokes the token's whole login."""
    row = await get_pool().fetchrow(
        "SELECT family_id, client_id FROM oauth_refresh_tokens WHERE token_hash = $1", _hash(token)
    )
    if row and (client_id is None or client_id == row["client_id"]):
        await get_pool().execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL",
            row["family_id"],
        )
    return JSONResponse({}, status_code=200)


# ── Connected apps (for the Settings screen) ──────────────────────────────────

@router.get("/api/oauth/connections")
async def list_connections(current_user: UserInDB = Depends(get_current_active_user)):
    rows = await get_pool().fetch(
        """
        SELECT c.client_id, c.client_name, MIN(t.created_at) AS connected_at, MAX(t.created_at) AS last_used_at
        FROM oauth_refresh_tokens t JOIN oauth_clients c ON c.client_id = t.client_id
        WHERE t.user_id = $1::uuid AND t.revoked_at IS NULL AND t.rotated_at IS NULL AND t.expires_at > now()
        GROUP BY c.client_id, c.client_name
        ORDER BY last_used_at DESC
        """,
        current_user.id,
    )
    return [dict(r) for r in rows]


@router.delete("/api/oauth/connections/{client_id}")
async def revoke_connection(client_id: str, current_user: UserInDB = Depends(get_current_active_user)):
    result = await get_pool().execute(
        "UPDATE oauth_refresh_tokens SET revoked_at = now() "
        "WHERE user_id = $1::uuid AND client_id = $2 AND revoked_at IS NULL",
        current_user.id, client_id,
    )
    logger.info(f"🔒 {current_user.email} revoked OAuth client {client_id} ({result})")
    return {"message": "Access revoked. The app will be signed out within the access token lifetime."}
