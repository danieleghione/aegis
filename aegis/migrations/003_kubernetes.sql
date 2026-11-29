-- v3: deploy reali su Kubernetes — vault cifrato delle credenziali, specifica dei workload, stato del target
ALTER TABLE environments ADD COLUMN workload_spec jsonb NOT NULL DEFAULT '{}';
CREATE TABLE vault_secrets(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, env_id uuid NOT NULL REFERENCES environments ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('kubeconfig','registry')), version int NOT NULL DEFAULT 1, kek_version int NOT NULL, wrapped_dek text NOT NULL, ciphertext text NOT NULL,
  meta jsonb NOT NULL DEFAULT '{}', created_by uuid, created_at timestamptz DEFAULT now(), rotated_at timestamptz, last_used_at timestamptz, UNIQUE(env_id, kind));
CREATE TABLE kube_targets(env_id uuid PRIMARY KEY REFERENCES environments ON DELETE CASCADE, tenant_id uuid NOT NULL, last_revision int NOT NULL DEFAULT 0,
  last_diff_at timestamptz, last_diff jsonb NOT NULL DEFAULT '[]', last_ok timestamptz, last_error text, error_count int NOT NULL DEFAULT 0, next_try_at timestamptz, audited_error text, updated_at timestamptz DEFAULT now());
