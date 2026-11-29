-- Aegis DevSecOps Platform — schema v1
CREATE TABLE IF NOT EXISTS schema_migrations(version int PRIMARY KEY, applied_at timestamptz DEFAULT now());
CREATE TABLE tenants(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text UNIQUE NOT NULL, created_at timestamptz DEFAULT now());

CREATE TABLE users(
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants,
  username text NOT NULL, display_name text, email text, pw_hash text, mfa_secret text, mfa_enabled boolean DEFAULT false,
  active boolean DEFAULT true, kind text NOT NULL DEFAULT 'local', issuer text, subject text, external_id text,
  created_at timestamptz DEFAULT now(), deactivated_at timestamptz, confirmed boolean NOT NULL DEFAULT true, requested_role text,
  UNIQUE(tenant_id, username));
CREATE UNIQUE INDEX users_fed ON users(tenant_id, issuer, subject) WHERE issuer IS NOT NULL;
CREATE TABLE groups(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, name text NOT NULL, external_id text, UNIQUE(tenant_id,name));
CREATE TABLE group_members(group_id uuid REFERENCES groups ON DELETE CASCADE, user_id uuid REFERENCES users ON DELETE CASCADE, PRIMARY KEY(group_id,user_id));
CREATE TABLE projects(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, name text NOT NULL, slug text NOT NULL,
  owner text, criticality text DEFAULT 'medium', profile jsonb DEFAULT '{}', external_ids jsonb DEFAULT '{}', created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,slug));
CREATE TABLE role_bindings(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants,
  user_id uuid REFERENCES users ON DELETE CASCADE, group_id uuid REFERENCES groups ON DELETE CASCADE, role text NOT NULL,
  project_id uuid REFERENCES projects, CHECK (user_id IS NOT NULL OR group_id IS NOT NULL));
CREATE TABLE tokens(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  kind text NOT NULL, hash text UNIQUE NOT NULL, scopes text[] DEFAULT '{}', project_id uuid, env_id uuid, expires_at timestamptz, revoked_at timestamptz,
  meta jsonb DEFAULT '{}', created_at timestamptz DEFAULT now());
CREATE TABLE secrets(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, name text NOT NULL, ciphertext text NOT NULL,
  project_id uuid, env_name text, created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,name));

CREATE TABLE repos(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, project_id uuid NOT NULL REFERENCES projects,
  name text NOT NULL, path text NOT NULL, default_branch text DEFAULT 'main', protected text[] DEFAULT '{main}', mirror_of text, created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,project_id,name));
CREATE TABLE push_log(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, repo_id uuid NOT NULL, pusher_id uuid, ref text, old text, new text, commit_author text, at timestamptz DEFAULT now());
CREATE TABLE changes(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, project_id uuid NOT NULL REFERENCES projects,
  title text, reason text, itsm jsonb DEFAULT '{}', created_by uuid, created_at timestamptz DEFAULT now());
CREATE TABLE merge_requests(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, repo_id uuid NOT NULL REFERENCES repos,
  change_id uuid REFERENCES changes, title text, source_branch text, target_branch text, head_commit text, base_commit text, state text DEFAULT 'open',
  author_id uuid, merged_commit text, required_checks text[] DEFAULT '{}', version int DEFAULT 1, created_at timestamptz DEFAULT now());
CREATE TABLE mr_reviews(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, mr_id uuid NOT NULL REFERENCES merge_requests, reviewer_id uuid NOT NULL,
  decision text NOT NULL, head_commit text NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE mr_checks(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, mr_id uuid NOT NULL REFERENCES merge_requests, name text NOT NULL,
  head_commit text NOT NULL, base_commit text NOT NULL, status text NOT NULL, run_id uuid, created_at timestamptz DEFAULT now());

CREATE TABLE runs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES tenants, project_id uuid NOT NULL REFERENCES projects,
  repo_id uuid NOT NULL REFERENCES repos, commit text NOT NULL, pipeline_path text DEFAULT '.aegis.yml', pipeline_def jsonb, trigger text, trust text DEFAULT 'proposed',
  status text DEFAULT 'queued', event_key text, mr_id uuid, created_by uuid, created_at timestamptz DEFAULT now(), started_at timestamptz, finished_at timestamptz,
  UNIQUE(tenant_id,event_key));
CREATE TABLE run_jobs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, run_id uuid NOT NULL REFERENCES runs ON DELETE CASCADE, name text NOT NULL,
  spec jsonb NOT NULL, needs text[] DEFAULT '{}', status text DEFAULT 'blocked', retries_left int DEFAULT 0, UNIQUE(run_id,name));
CREATE TABLE job_attempts(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, run_id uuid NOT NULL, job_id uuid NOT NULL REFERENCES run_jobs ON DELETE CASCADE,
  n int NOT NULL, status text DEFAULT 'queued', pool text DEFAULT 'untrusted', runner_id text, lease_expires timestamptz, lease_token text, runner_image text,
  exit_cause text, exit_code int, log text DEFAULT '', started_at timestamptz, finished_at timestamptz, result jsonb DEFAULT '{}', created_at timestamptz DEFAULT now(),
  UNIQUE(job_id,n));
CREATE TABLE test_results(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, run_id uuid NOT NULL, attempt_id uuid NOT NULL, junit jsonb, coverage jsonb, analyzer jsonb);

CREATE TABLE blobs(tenant_id uuid NOT NULL, digest text NOT NULL, size bigint NOT NULL, media_type text, created_at timestamptz DEFAULT now(), PRIMARY KEY(tenant_id,digest));
CREATE TABLE oci_repos(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid, name text NOT NULL, UNIQUE(tenant_id,name));
CREATE TABLE oci_manifests(tenant_id uuid NOT NULL, repo text NOT NULL, digest text NOT NULL, media_type text, refs text[] DEFAULT '{}', PRIMARY KEY(tenant_id,repo,digest));
CREATE TABLE oci_tags(tenant_id uuid NOT NULL, repo text NOT NULL, tag text NOT NULL, digest text NOT NULL, immutable boolean DEFAULT false, PRIMARY KEY(tenant_id,repo,tag));
CREATE TABLE oci_uploads(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, repo text, size bigint DEFAULT 0, created_at timestamptz DEFAULT now());
CREATE TABLE build_outputs(tenant_id uuid NOT NULL, run_id uuid NOT NULL, digest text NOT NULL, repo text, kind text, PRIMARY KEY(tenant_id,run_id,digest));
CREATE TABLE signing_keys(key_id text PRIMARY KEY, tenant_id uuid NOT NULL, purpose text NOT NULL, public_key text NOT NULL, status text DEFAULT 'active', created_at timestamptz DEFAULT now(), revoked_at timestamptz, scope_project uuid);
CREATE TABLE attestations(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, subject_digest text NOT NULL, statement jsonb NOT NULL, signature text NOT NULL, key_id text NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE sboms(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, subject_digest text NOT NULL, doc jsonb NOT NULL, doc_hash text NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE sbom_components(tenant_id uuid NOT NULL, subject_digest text NOT NULL, name text NOT NULL, version text, ecosystem text, purl text);
CREATE INDEX ON sbom_components(tenant_id, name, version);

CREATE TABLE releases(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL REFERENCES projects, version text NOT NULL,
  change_id uuid, run_id uuid, commits jsonb DEFAULT '{}', status text DEFAULT 'candidate', created_by uuid, created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,project_id,version));
CREATE TABLE release_items(release_id uuid NOT NULL REFERENCES releases ON DELETE CASCADE, tenant_id uuid NOT NULL, digest text NOT NULL, role text NOT NULL, repo_id uuid, oci_repo text, PRIMARY KEY(release_id,digest));
CREATE TABLE environments(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL REFERENCES projects, name text NOT NULL, kind text NOT NULL,
  config_repo_id uuid, config_path text DEFAULT '.', config_revision text, namespace text, owner text, policy_name text, drift_mode text DEFAULT 'observe',
  desired_revision int DEFAULT 0, itsm_required boolean DEFAULT false, agent_stale_after int DEFAULT 180, driver text DEFAULT 'sim', rollout_timeout_s int DEFAULT 600, created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,project_id,name));
CREATE TABLE agents(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, name text NOT NULL, env_id uuid REFERENCES environments, user_id uuid, last_contact timestamptz, version text, interval_s int DEFAULT 30, alerted_at timestamptz, UNIQUE(tenant_id,name));
CREATE TABLE promotions(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, release_id uuid NOT NULL REFERENCES releases, env_id uuid NOT NULL REFERENCES environments,
  base_revision int NOT NULL, state text NOT NULL DEFAULT 'requested', requested_by uuid NOT NULL, idem_key text, request_hash text, pending jsonb DEFAULT '[]', config_revision text,
  input_hash text, itsm_ref text, desired_revision int, reason text, rollback_of uuid, version int DEFAULT 1, created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now(),
  UNIQUE(tenant_id,idem_key));
CREATE TABLE approvals(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, promotion_id uuid NOT NULL REFERENCES promotions, release_id uuid NOT NULL, env_id uuid NOT NULL,
  subject_id uuid NOT NULL, subject_issuer text, subject_name text, decision text NOT NULL, input_hash text NOT NULL, valid boolean DEFAULT true, created_at timestamptz DEFAULT now());
CREATE TABLE desired_states(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, env_id uuid NOT NULL REFERENCES environments, revision int NOT NULL, release_id uuid, promotion_id uuid,
  digests jsonb NOT NULL, config_revision text, manifest jsonb, signature text, key_id text, created_at timestamptz DEFAULT now(), UNIQUE(env_id,revision));
CREATE TABLE deployments(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, env_id uuid NOT NULL, release_id uuid, promotion_id uuid, desired_revision int, state text DEFAULT 'in_progress',
  rollback_of uuid, failure_of uuid, started_at timestamptz DEFAULT now(), finished_at timestamptz);
CREATE TABLE observations(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, env_id uuid NOT NULL, agent_id uuid, observed_at timestamptz DEFAULT now(), observed_revision int, digests jsonb, health text, sync text, diff jsonb, detail jsonb);
CREATE INDEX ON observations(tenant_id, env_id, observed_at DESC);
CREATE TABLE migrations_class(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, release_id uuid NOT NULL, classification text NOT NULL, procedure_ref text, approved_by uuid);

CREATE TABLE advisories(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, ecosystem text, package text NOT NULL, introduced text, fixed text, identifier text NOT NULL, severity text NOT NULL, summary text, UNIQUE(tenant_id,identifier,package));
CREATE TABLE feed_state(tenant_id uuid PRIMARY KEY, version text, updated_at timestamptz);
CREATE TABLE scans(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, digest text, run_id uuid, kind text, engine text, engine_version text, rules_version text, feed_version text, feed_updated_at timestamptz, scope text, created_at timestamptz DEFAULT now());
CREATE TABLE findings(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, identity text NOT NULL, kind text, component text, version text, identifier text, severity text, title text,
  status text DEFAULT 'open', assignee uuid, fp_reason text, fixed_verified_at timestamptz, first_seen timestamptz DEFAULT now(), UNIQUE(tenant_id,project_id,identity));
CREATE TABLE occurrences(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, finding_id uuid NOT NULL REFERENCES findings, scan_id uuid NOT NULL REFERENCES scans, digest text, component text, version text, path text, line int, observed_at timestamptz DEFAULT now());
CREATE TABLE vuln_cases(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, finding_id uuid NOT NULL, owner text, due timestamptz, status text DEFAULT 'open', mitigation text, envs jsonb DEFAULT '[]', created_at timestamptz DEFAULT now());
CREATE TABLE waivers(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, rule text NOT NULL, object_type text NOT NULL, object_id text NOT NULL, target_env text NOT NULL, owner text NOT NULL, reason text NOT NULL,
  compensating text NOT NULL, expires_at timestamptz NOT NULL, created_by uuid, created_at timestamptz DEFAULT now());
CREATE TABLE quality_results(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, run_id uuid, project_id uuid, commit text, base text, issues jsonb, coverage jsonb, created_at timestamptz DEFAULT now());

CREATE TABLE policies(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, name text NOT NULL, scope text NOT NULL DEFAULT 'org', project_id uuid, version int NOT NULL, rules jsonb NOT NULL,
  effective_from timestamptz DEFAULT now(), owner text, authored_by uuid, reviewed_by uuid, precedence int DEFAULT 0, status text DEFAULT 'active', created_at timestamptz DEFAULT now());
CREATE UNIQUE INDEX policies_uniq ON policies(tenant_id,name,scope,coalesce(project_id,'00000000-0000-0000-0000-000000000000'::uuid),version);
CREATE TABLE policy_decisions(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, subject_type text, subject_id text, policy_versions jsonb, input jsonb, outcome text, reasons jsonb, created_at timestamptz DEFAULT now());
CREATE TABLE emergency_access(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, user_id uuid NOT NULL, reason text, expires_at timestamptz, notified boolean DEFAULT false, reviewed_by uuid, created_at timestamptz DEFAULT now());

CREATE TABLE audit_events(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, ts timestamptz NOT NULL DEFAULT now(), actor text, action text NOT NULL, object_type text, object_id text, scope text, outcome text, detail jsonb,
  correlation_id text, prev_hash text, hash text NOT NULL);
CREATE INDEX ON audit_events(tenant_id, id);
CREATE OR REPLACE FUNCTION audit_immutable() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$ LANGUAGE plpgsql;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();
CREATE TABLE audit_manifests(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, from_id bigint, to_id bigint, head_hash text, signature text, key_id text, created_at timestamptz DEFAULT now(), escrow_path text);

CREATE TABLE outbox(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, event_id uuid NOT NULL DEFAULT gen_random_uuid(), type text NOT NULL, aggregate_id text, seq bigint, correlation_id text, project_id uuid, severity text,
  payload jsonb, created_at timestamptz DEFAULT now(), dispatched_at timestamptz);
CREATE TABLE agg_seq(tenant_id uuid, aggregate_id text, seq bigint, PRIMARY KEY(tenant_id,aggregate_id));
CREATE TABLE idempotency(tenant_id uuid NOT NULL, key text NOT NULL, endpoint text NOT NULL, request_hash text NOT NULL, response jsonb, status_code int, PRIMARY KEY(tenant_id,key,endpoint));
CREATE TABLE connector_instances(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid, connector_id text NOT NULL, name text NOT NULL, config jsonb DEFAULT '{}', secret_refs jsonb DEFAULT '{}',
  active boolean DEFAULT true, binding text DEFAULT 'informative', rate_limit int DEFAULT 60, filters jsonb DEFAULT '{}', last_success timestamptz, last_error text, created_at timestamptz DEFAULT now(), UNIQUE(tenant_id,name));
CREATE TABLE deliveries(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, instance_id uuid NOT NULL REFERENCES connector_instances, event_id uuid, type text, payload jsonb, status text DEFAULT 'pending',
  attempts int DEFAULT 0, next_at timestamptz DEFAULT now(), last_error text, last_error_kind text, created_at timestamptz DEFAULT now(), delivered_at timestamptz);
CREATE TABLE inbound_events(tenant_id uuid NOT NULL, source text NOT NULL, event_id text NOT NULL, received_at timestamptz DEFAULT now(), PRIMARY KEY(tenant_id,source,event_id));
CREATE TABLE itsm_links(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, change_id uuid, promotion_id uuid, instance_id uuid, system text, external_key text, snapshot jsonb, state text DEFAULT 'pending', decision text, decided_at timestamptz,
  release_id uuid, env_id uuid);
CREATE TABLE cmdb_links(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, ci_key text NOT NULL, origin_instance uuid, fields jsonb DEFAULT '{}');
CREATE TABLE export_log(id bigserial PRIMARY KEY, tenant_id uuid NOT NULL, instance_id uuid NOT NULL, audit_id bigint NOT NULL, exported_at timestamptz DEFAULT now(), UNIQUE(instance_id,audit_id));

CREATE TABLE iac_workspaces(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, name text NOT NULL, engine text DEFAULT 'builtin', backend text, providers jsonb DEFAULT '{}',
  lockfile text, module_rev text, repo_id uuid, path text DEFAULT '.', inputs jsonb DEFAULT '{}', state_serial int DEFAULT 0, locked_by text, lock_since timestamptz, status text DEFAULT 'ready', UNIQUE(tenant_id,project_id,name));
CREATE TABLE iac_state_versions(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, workspace_id uuid NOT NULL, serial int NOT NULL, ciphertext text NOT NULL, created_at timestamptz DEFAULT now(), UNIQUE(workspace_id,serial));
CREATE TABLE iac_plans(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, workspace_id uuid NOT NULL, state_serial int NOT NULL, inputs_hash text NOT NULL, plan_cipher text NOT NULL, plan_hash text NOT NULL,
  summary jsonb, destructive boolean DEFAULT false, status text DEFAULT 'planned', approved_by uuid, approval_hash text, window_ok boolean DEFAULT false, approval_window jsonb, created_by uuid, created_at timestamptz DEFAULT now(), change_id uuid);
CREATE TABLE iac_runs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, workspace_id uuid NOT NULL, plan_id uuid, kind text, status text, log text DEFAULT '', applied jsonb DEFAULT '[]', started_at timestamptz DEFAULT now(), finished_at timestamptz, change_id uuid, release_id uuid);
CREATE TABLE iac_drift(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, workspace_id uuid NOT NULL, kind text, detail jsonb, at timestamptz DEFAULT now());
CREATE TABLE inventories(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, name text NOT NULL, doc jsonb NOT NULL, version int DEFAULT 1, UNIQUE(tenant_id,project_id,name));
CREATE TABLE config_runs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid NOT NULL, inventory_snapshot jsonb, profile jsonb, mode text, batch int, max_fail_pct int, status text, parent_id uuid, change_id uuid,
  created_by uuid, created_at timestamptz DEFAULT now());
CREATE TABLE host_results(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, run_id uuid NOT NULL REFERENCES config_runs, host text NOT NULL, initial_state jsonb, tasks jsonb, outcome text, changes jsonb, batch_no int, at timestamptz DEFAULT now());

CREATE TABLE evidence(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, release_id uuid, kind text NOT NULL, hash text NOT NULL, classification text DEFAULT 'internal', issuer text, schema_version text DEFAULT '1', scope text,
  retention_until timestamptz, blob_ptr text, legal_hold boolean DEFAULT false, class text DEFAULT 'evidence', created_at timestamptz DEFAULT now());
CREATE TABLE retention_rules(tenant_id uuid NOT NULL, class text NOT NULL, days int NOT NULL, PRIMARY KEY(tenant_id,class));
CREATE TABLE legal_holds(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, subject_type text, subject_id text, reason text, released_at timestamptz);
CREATE TABLE compliance_controls(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, framework text NOT NULL, edition text, reference text NOT NULL, title text, owner text, applicability text DEFAULT 'pending', rationale text,
  frequency_days int DEFAULT 90, expected_evidence jsonb DEFAULT '[]', reviewed_by text, reviewed_at timestamptz, UNIQUE(tenant_id,framework,reference));
CREATE TABLE control_evidence(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, control_id uuid NOT NULL REFERENCES compliance_controls, kind text NOT NULL, ref text, collected_at timestamptz DEFAULT now(), valid_until timestamptz);
CREATE TABLE incidents(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, title text, aware_at timestamptz, significant boolean, status text DEFAULT 'open', release_ids jsonb DEFAULT '[]', timeline jsonb DEFAULT '[]', notifications jsonb DEFAULT '[]', created_at timestamptz DEFAULT now());
CREATE TABLE backups(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid, path text, taken_at timestamptz DEFAULT now(), kind text, checksum text);
CREATE TABLE notifications_inbox(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, user_id uuid, subject text, body text, link text, created_at timestamptz DEFAULT now(), read boolean DEFAULT false);
CREATE TABLE ssh_keys(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, title text, public_key text NOT NULL, fingerprint text UNIQUE NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE connector_packages(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, connector_id text NOT NULL, version text NOT NULL, manifest jsonb NOT NULL, signature text NOT NULL, key_id text, code text NOT NULL, status text DEFAULT 'active', installed_at timestamptz DEFAULT now(), UNIQUE(tenant_id,connector_id,version));
CREATE TABLE tenant_settings(tenant_id uuid NOT NULL, key text NOT NULL, value jsonb, PRIMARY KEY(tenant_id,key));
ALTER TABLE connector_instances ADD COLUMN package_version text, ADD COLUMN health jsonb DEFAULT '{}', ADD COLUMN identity_user uuid;
CREATE INDEX ON release_items(tenant_id, digest);
CREATE INDEX ON desired_states(tenant_id, env_id, revision);
CREATE INDEX ON deployments(tenant_id, env_id, started_at DESC);
CREATE INDEX ON build_outputs(tenant_id, digest);
CREATE INDEX ON audit_events(tenant_id, object_type, object_id);
CREATE INDEX ON occurrences(tenant_id, digest);
CREATE INDEX ON deliveries(tenant_id, status, next_at);
CREATE INDEX ON attestations(tenant_id, subject_digest);
CREATE INDEX ON observations(env_id, observed_at DESC);
CREATE INDEX ON agents(env_id, last_contact DESC);
CREATE INDEX ON deployments(env_id, started_at DESC);
CREATE INDEX ON sbom_components(tenant_id, lower(name), version);
CREATE INDEX ON promotions(tenant_id, project_id, created_at DESC);
CREATE INDEX ON job_attempts(tenant_id, status, pool, created_at);
