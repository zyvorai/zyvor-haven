-- Per-client claim mappings (docs/claim-mapping.md): declarative rules that
-- derive custom string claims from a user's groups and roles. One JSON document
-- {"rules":[...],"defaults":{...}}; empty string = none. Validated in core.
ALTER TABLE clients ADD COLUMN IF NOT EXISTS claim_mappings text NOT NULL DEFAULT '';
