-- v8: centro di cybersecurity: strumenti di analisi esterni, richieste di deroga
CREATE TABLE sec_tools(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, name text NOT NULL, kind text NOT NULL, format text NOT NULL, enabled boolean NOT NULL DEFAULT true,
  description text, severity_map jsonb NOT NULL DEFAULT '{}', min_severity text NOT NULL DEFAULT 'low', project_ids uuid[], created_by uuid, created_at timestamptz DEFAULT now(),
  last_report_at timestamptz, reports int NOT NULL DEFAULT 0, UNIQUE(tenant_id, name));
CREATE TABLE waiver_requests(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, project_id uuid NOT NULL REFERENCES projects, finding_id uuid NOT NULL REFERENCES findings,
  env_name text NOT NULL, days int NOT NULL, reason text NOT NULL, compensating text, requested_by uuid NOT NULL, status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  decided_by uuid, decided_at timestamptz, decision_note text, waiver_id uuid, created_at timestamptz DEFAULT now());
CREATE INDEX waiver_requests_status ON waiver_requests(tenant_id, status, created_at DESC);
ALTER TABLE scans ADD COLUMN report_hash text;
