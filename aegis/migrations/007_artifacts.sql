-- v7: sezione «Artefatti» (stile registry): quando è stato pubblicato un manifest, da chi, quante volte è stato scaricato; quando è stato spostato un tag
ALTER TABLE oci_manifests ADD COLUMN created_at timestamptz DEFAULT now(), ADD COLUMN pushed_by uuid, ADD COLUMN pulls bigint NOT NULL DEFAULT 0, ADD COLUMN last_pulled_at timestamptz;
ALTER TABLE oci_tags ADD COLUMN updated_at timestamptz DEFAULT now();
UPDATE oci_manifests m SET created_at = b.created_at FROM blobs b WHERE b.tenant_id = m.tenant_id AND b.digest = m.digest;     -- per i dati già presenti: la data in cui il manifest è stato salvato
UPDATE oci_tags t SET updated_at = m.created_at FROM oci_manifests m WHERE m.tenant_id = t.tenant_id AND m.digest = t.digest AND m.repo = t.repo;
CREATE INDEX oci_manifests_repo ON oci_manifests(tenant_id, repo, created_at DESC);
