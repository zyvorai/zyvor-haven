-- Per-client logo (docs/branding-and-i18n.md): an uploaded image (PNG, JPEG,
-- WebP or sanitised SVG, at most 64 KB) that Haven serves itself from
-- /realms/{realm}/clients/{clientId}/logo. logo_type is empty when there is
-- none; logo_version is the content hash (ETag). The image bytes are kept out
-- of the columns every client read selects.
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_type text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_version text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo bytea;
