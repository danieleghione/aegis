-- v6: assistenti AI delegati (client MCP) con identità propria, ruoli limitati e un proprietario umano responsabile
CREATE TABLE ai_agents(user_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE, tenant_id uuid NOT NULL REFERENCES tenants, provider text NOT NULL,
  owner_id uuid NOT NULL REFERENCES users, project_id uuid, created_at timestamptz DEFAULT now(), rotated_at timestamptz);
CREATE INDEX ai_agents_owner ON ai_agents(tenant_id, owner_id);
