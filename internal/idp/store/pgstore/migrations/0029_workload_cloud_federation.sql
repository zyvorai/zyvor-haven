-- Workload identities for cloud federation (docs/cloud-federation.md): an
-- allow-list of audiences the workload may request, an option to leave azp out
-- of the issued token (AWS IAM OIDC reads azp as the audience), and a subject
-- template. The defaults (empty list, false, empty) keep the old behaviour.
ALTER TABLE workload_identities ADD COLUMN IF NOT EXISTS audiences text[] NOT NULL DEFAULT '{}';
ALTER TABLE workload_identities ADD COLUMN IF NOT EXISTS omit_azp boolean NOT NULL DEFAULT false;
ALTER TABLE workload_identities ADD COLUMN IF NOT EXISTS subject_template text NOT NULL DEFAULT '';
