-- Persisted note ordering, list indexes and full-text search index.
-- Additive only: safe to run while an older app version is live.

ALTER TABLE notes ADD COLUMN IF NOT EXISTS position double precision;

-- Backfill: keep today's visual order (the sidebar sorted by created_at ascending).
UPDATE notes n
SET position = o.rn
FROM (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY user_id, folder_id ORDER BY created_at, id) AS rn
    FROM notes
) o
WHERE n.id = o.id AND n.position IS NULL;

CREATE INDEX IF NOT EXISTS notes_user_folder_position_idx ON notes (user_id, folder_id, position);
CREATE INDEX IF NOT EXISTS notes_user_updated_idx        ON notes (user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS notes_folder_idx              ON notes (folder_id);
CREATE INDEX IF NOT EXISTS folders_user_parent_idx       ON folders (user_id, parent_id);
CREATE INDEX IF NOT EXISTS folders_parent_idx            ON folders (parent_id);
CREATE INDEX IF NOT EXISTS note_shares_email_idx         ON note_shares (shared_with_email);
CREATE INDEX IF NOT EXISTS folder_shares_email_idx       ON folder_shares (shared_with_email);

-- Full-text search over title + content with HTML tags stripped.
-- 'simple' config: no language stemming, works for any language.
-- The expression must match the one used in /api/notes/search exactly.
CREATE INDEX IF NOT EXISTS notes_fts_idx ON notes USING GIN (
    to_tsvector('simple', coalesce(title, '') || ' ' || regexp_replace(coalesce(content, ''), '<[^>]+>', ' ', 'g'))
);
