-- v5: archiviazione su S3 (codice e artefatti), cifrata sul lato client prima di lasciare la piattaforma
CREATE TABLE storage_config(tenant_id uuid PRIMARY KEY REFERENCES tenants, endpoint text NOT NULL, region text NOT NULL DEFAULT 'us-east-1', bucket text NOT NULL, prefix text NOT NULL DEFAULT 'aegis',
  path_style boolean NOT NULL DEFAULT true, ca_pem text, sse text, cache_max_gb int, enabled boolean NOT NULL DEFAULT false,
  cred_version int NOT NULL DEFAULT 1, kek_version int NOT NULL, wrapped_dek text NOT NULL, ciphertext text NOT NULL,
  last_ok timestamptz, last_error text, updated_by uuid, updated_at timestamptz DEFAULT now());
CREATE TABLE storage_objects(tenant_id uuid NOT NULL, kind text NOT NULL CHECK (kind IN ('blob','repo')), name text NOT NULL, remote_key text NOT NULL, size bigint NOT NULL DEFAULT 0, fingerprint text,
  synced_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id, kind, name));
