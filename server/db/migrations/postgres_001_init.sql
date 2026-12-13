-- CrisisSense PostgreSQL 16 + PostGIS + pgvector Initial Migration
-- Covers all relational tables, spatial geography columns, vector embeddings,
-- transactional outbox/DLQ, idempotency keys, RBAC, and immutable audit logs.

CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  role_name TEXT NOT NULL REFERENCES roles(name) ON UPDATE CASCADE,
  token_hash TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS locations (
  canonical_key TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  district TEXT NOT NULL,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  geom GEOGRAPHY(POINT, 4326),
  embedding vector(384),
  aliases_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  category TEXT NOT NULL DEFAULT 'gazetteer',
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS citizen_reports (
  id TEXT PRIMARY KEY,
  raw_masked_text TEXT NOT NULL,
  source TEXT NOT NULL,
  language TEXT NOT NULL,
  pii_metadata_json JSONB NOT NULL,
  security_flags_json JSONB NOT NULL,
  data_origin TEXT NOT NULL DEFAULT 'live',
  idempotency_key TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS media_attachments (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
  modality TEXT NOT NULL CHECK (modality IN ('image', 'audio', 'video')),
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  sha256 TEXT,
  storage_uri TEXT,
  metadata_json JSONB,
  analysis_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  report_id TEXT REFERENCES citizen_reports(id) ON DELETE SET NULL,
  cluster_id TEXT NOT NULL,
  canonical_key TEXT,
  hazard_type TEXT NOT NULL DEFAULT 'general',
  urgency TEXT NOT NULL CHECK (urgency IN ('Critical', 'High', 'Medium', 'Low')),
  priority_score DOUBLE PRECISION NOT NULL CHECK (priority_score >= 0 AND priority_score <= 100),
  verification_status TEXT NOT NULL CHECK (
    verification_status IN ('pending', 'needs_verification', 'confirmed', 'edited', 'rejected', 'escalated')
  ),
  needs_verification BOOLEAN NOT NULL DEFAULT TRUE,
  location_verified BOOLEAN NOT NULL DEFAULT FALSE,
  lat DOUBLE PRECISION,
  lng DOUBLE PRECISION,
  geom GEOGRAPHY(POINT, 4326),
  embedding vector(384),
  people_count INTEGER CHECK (people_count IS NULL OR people_count >= 1),
  operator_notes TEXT,
  escalation_reason TEXT,
  merged_count INTEGER NOT NULL DEFAULT 1,
  data_origin TEXT NOT NULL DEFAULT 'live',
  pipeline_mode TEXT NOT NULL,
  record_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_reports (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
  linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (incident_id, report_id)
);

CREATE TABLE IF NOT EXISTS extracted_entities (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
  incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
  entity_type TEXT NOT NULL,
  entity_value TEXT NOT NULL,
  evidence_quote TEXT,
  confidence DOUBLE PRECISION NOT NULL,
  confidence_source TEXT NOT NULL DEFAULT 'deterministic_rule',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_events (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS verification_records (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('confirm', 'edit', 'reject', 'escalate', 'link')),
  previous_status TEXT NOT NULL,
  next_status TEXT NOT NULL,
  operator_notes TEXT,
  edits_json JSONB,
  linked_incident_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  escalation_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_links (
  id TEXT PRIMARY KEY,
  source_incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  target_incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  link_type TEXT NOT NULL CHECK (link_type IN ('operator_link', 'cluster_member', 'contradiction')),
  created_by TEXT NOT NULL,
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (source_incident_id, target_incident_id, link_type)
);

CREATE TABLE IF NOT EXISTS incident_clusters (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  canonical_location TEXT,
  lat DOUBLE PRECISION,
  lng DOUBLE PRECISION,
  geom GEOGRAPHY(POINT, 4326),
  hazard_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  incident_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  report_count INTEGER NOT NULL DEFAULT 1,
  contradictions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  first_seen_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS resource_inventory (
  id TEXT PRIMARY KEY,
  unit_name TEXT NOT NULL,
  team_type TEXT NOT NULL,
  category TEXT NOT NULL,
  base_location TEXT NOT NULL,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  geom GEOGRAPHY(POINT, 4326),
  total_units INTEGER NOT NULL CHECK (total_units >= 0),
  available_units INTEGER NOT NULL CHECK (available_units >= 0),
  status TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS resource_recommendations (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  resource_id TEXT REFERENCES resource_inventory(id) ON DELETE SET NULL,
  team_type TEXT NOT NULL,
  resources_json JSONB NOT NULL,
  priority INTEGER NOT NULL CHECK (priority >= 1),
  distance_km DOUBLE PRECISION,
  rationale TEXT NOT NULL,
  requires_operator_approval BOOLEAN NOT NULL DEFAULT TRUE CHECK (requires_operator_approval = TRUE),
  approval_status TEXT NOT NULL DEFAULT 'pending_approval',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS operator_actions (
  id TEXT PRIMARY KEY,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action_type TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  request_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  details_json JSONB NOT NULL,
  request_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_runs (
  id TEXT PRIMARY KEY,
  report_id TEXT,
  stage TEXT NOT NULL,
  provider TEXT NOT NULL,
  model_id TEXT NOT NULL,
  prompt_version TEXT NOT NULL,
  modality TEXT NOT NULL,
  status TEXT NOT NULL,
  latency_ms DOUBLE PRECISION NOT NULL,
  input_tokens INTEGER,
  output_tokens INTEGER,
  estimated_cost_usd DOUBLE PRECISION,
  error_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluation_results (
  id TEXT PRIMARY KEY,
  model_id TEXT NOT NULL,
  prompt_version TEXT NOT NULL,
  mode TEXT NOT NULL,
  total_cases INTEGER NOT NULL,
  urgency_accuracy DOUBLE PRECISION NOT NULL,
  critical_high_f1 DOUBLE PRECISION NOT NULL,
  hallucination_rate DOUBLE PRECISION NOT NULL,
  location_presence_accuracy DOUBLE PRECISION NOT NULL,
  report_json JSONB NOT NULL,
  evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS outbox_events (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dlq_events (
  id TEXT PRIMARY KEY,
  outbox_event_id TEXT NOT NULL,
  topic TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  attempts INTEGER NOT NULL,
  error_reason TEXT NOT NULL,
  failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  key TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_locations_geom ON locations USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_incidents_geom ON incidents USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_resources_geom ON resource_inventory USING GIST (geom);
CREATE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents (cluster_id);
CREATE INDEX IF NOT EXISTS idx_incidents_key_hazard ON incidents (canonical_key, hazard_type);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (verification_status, urgency);
CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs (entity_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_model_runs_created ON model_runs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_media_expires ON media_attachments (expires_at);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys (expires_at);
