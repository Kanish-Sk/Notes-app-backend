-- OAuth 2.1 authorization server for MCP clients (Claude connector).
-- Public clients only (PKCE, no client secret). Codes and refresh tokens are stored hashed.

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id     text PRIMARY KEY,
    client_name   text NOT NULL DEFAULT 'MCP client',
    redirect_uris text[] NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash      text PRIMARY KEY,
    client_id      text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri   text NOT NULL,
    code_challenge text NOT NULL,
    scope          text NOT NULL DEFAULT 'notes',
    resource       text,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz
);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash   text PRIMARY KEY,
    family_id    uuid NOT NULL,          -- all rotations of one login share a family
    client_id    text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope        text NOT NULL DEFAULT 'notes',
    resource     text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    rotated_at   timestamptz,            -- set when exchanged for a new token
    revoked_at   timestamptz
);

CREATE INDEX IF NOT EXISTS oauth_refresh_user_idx   ON oauth_refresh_tokens (user_id, client_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_family_idx ON oauth_refresh_tokens (family_id);
