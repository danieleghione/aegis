-- v2: ambienti simulati gestiti dalla piattaforma (nessun agente esterno) e relativi controlli didattici
CREATE TABLE sim_targets(env_id uuid PRIMARY KEY REFERENCES environments ON DELETE CASCADE, tenant_id uuid NOT NULL,
  state jsonb NOT NULL DEFAULT '{"workloads":{},"fail_rollout":false}', last_revision int NOT NULL DEFAULT 0, updated_at timestamptz DEFAULT now());
