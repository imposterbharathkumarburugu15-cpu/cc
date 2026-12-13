import type { DatabaseSync } from 'node:sqlite';
import type {
  AuditLogEntry,
  DataOriginBadge,
  DlqEvent,
  EvaluationComparisonEntry,
  IncidentCluster,
  IncidentLink,
  IncidentRecord,
  MediaAnalysisResult,
  MediaAttachmentInput,
  ModelRunRecord,
  OutboxEvent,
  ResourceInventoryItem,
  ResourceRecommendationRecord,
  TrustMetricsReport,
  UserRole,
  VerificationRecord,
} from '../../shared/index.js';

export type DbStatus = 'healthy' | 'degraded' | 'unavailable';

export interface StoredLocationRow {
  canonicalKey: string;
  name: string;
  district: string;
  lat: number;
  lng: number;
  aliases: string[];
}

export interface StoredUserRecord {
  id: string;
  username: string;
  displayName: string;
  role: UserRole;
}

export interface CitizenReportInput {
  id: string;
  maskedText: string;
  source: string;
  language: string;
  piiMetadata: unknown;
  securityFlags: unknown;
  dataOrigin?: DataOriginBadge;
  idempotencyKey?: string | null;
  createdAt: string;
}

export interface IdempotencyRecord {
  key: string;
  route: string;
  requestHash: string;
  statusCode: number;
  responseJson: string;
  createdAt: string;
  expiresAt: string;
}

export interface OutboxEnqueueInput {
  id?: string;
  topic: string;
  eventType: string;
  payload: Record<string, unknown>;
  maxAttempts?: number;
  nextAttemptAt?: string;
}

export interface QueueDepthSnapshot {
  pending: number;
  processing: number;
  failed: number;
  dlq: number;
  totalActive: number;
}

export interface PurgeResult {
  modelRunsDeleted: number;
  idempotencyDeleted: number;
  expiredMediaDeleted: number;
  simulatedIncidentsDeleted: number;
}

export interface CrisisRepository {
  readonly backend: 'sqlite' | 'postgres';
  readonly configured: boolean;
  getDbStatus(): DbStatus;
  getSpillPendingCount(): number;
  replaySpill(): Promise<{ replayed: number; remaining: number }>;
  close(): void;

  upsertRole(role: {
    id: string;
    name: UserRole;
    permissions: string[];
  }): void;
  upsertUser(user: {
    id: string;
    username: string;
    displayName: string;
    role: UserRole;
    tokenHash: string;
    active?: boolean;
  }): void;
  findUserByTokenHash(tokenHash: string): StoredUserRecord | null;

  upsertLocation(loc: {
    canonicalKey: string;
    name: string;
    district: string;
    lat: number;
    lng: number;
    aliases: string[];
    category?: string;
    verifiedAt?: string;
  }): void;
  listLocations(): StoredLocationRow[];

  upsertResourceInventory(item: ResourceInventoryItem): void;
  listResourceInventory(): ResourceInventoryItem[];

  saveCitizenReport(report: CitizenReportInput): void;
  saveMediaAttachment(
    attachment: MediaAttachmentInput & {
      reportId: string;
      analysis?: MediaAnalysisResult | null;
      expiresAt?: string | null;
    },
  ): void;
  listExpiredMedia(
    nowIso: string,
  ): Array<{ id: string; storageUri: string | null }>;
  deleteExpiredMediaRecords(nowIso: string): number;

  upsertIncident(
    record: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void;
  mergeIncidentTransactional(
    existing: IncidentRecord,
    incoming: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void;
  getIncidentById(id: string): IncidentRecord | null;
  listIncidents(): Array<{
    record: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
  }>;
  deleteAllIncidents(): void;

  saveVerificationMutation(params: {
    incident: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
    verificationRecord: VerificationRecord;
    auditLog: AuditLogEntry;
    links?: IncidentLink[];
  }): void;
  listVerificationRecords(incidentId?: string): VerificationRecord[];
  listIncidentLinks(incidentId?: string): IncidentLink[];

  upsertIncidentCluster(cluster: IncidentCluster): void;
  listIncidentClusters(): IncidentCluster[];

  saveResourceRecommendations(
    incidentId: string,
    recs: ResourceRecommendationRecord[],
  ): void;
  listResourceRecommendations(
    incidentId?: string,
  ): ResourceRecommendationRecord[];

  appendAuditLog(entry: AuditLogEntry): void;
  listAuditLogs(limit?: number, entityId?: string): AuditLogEntry[];

  saveModelRun(run: ModelRunRecord): void;
  listModelRuns(limit?: number): ModelRunRecord[];

  saveEvaluationResult(
    report: TrustMetricsReport & {
      id: string;
      modelId?: string;
      promptVersion?: string;
    },
  ): void;
  listEvaluationResults(limit?: number): EvaluationComparisonEntry[];

  getIdempotencyRecord(key: string): IdempotencyRecord | null;
  saveIdempotencyRecord(record: IdempotencyRecord): void;

  enqueueOutboxEvent(input: OutboxEnqueueInput): OutboxEvent;
  claimOutboxEvents(limit: number, nowIso?: string): OutboxEvent[];
  ackOutboxEvent(id: string): void;
  retryOrDlqOutboxEvent(
    id: string,
    errorReason: string,
    nextAttemptAt: string,
  ): { movedToDlq: boolean; event: OutboxEvent | null };
  listOutboxEvents(status?: OutboxEvent['status'], limit?: number): OutboxEvent[];
  listDlqEvents(limit?: number): DlqEvent[];
  getQueueDepth(): QueueDepthSnapshot;

  purgeExpiredRecords(params: {
    modelRunCutoffIso: string;
    nowIso: string;
    simulationCutoffIso: string;
  }): PurgeResult;
}

export const SQLITE_SCHEMA_STATEMENTS: ReadonlyArray<string> = [
  `CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    permissions_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role_name TEXT NOT NULL REFERENCES roles(name) ON UPDATE CASCADE,
    token_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS locations (
    canonical_key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    district TEXT NOT NULL,
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    aliases_json TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'gazetteer',
    verified_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS citizen_reports (
    id TEXT PRIMARY KEY,
    raw_masked_text TEXT NOT NULL,
    source TEXT NOT NULL,
    language TEXT NOT NULL,
    pii_metadata_json TEXT NOT NULL,
    security_flags_json TEXT NOT NULL,
    data_origin TEXT NOT NULL DEFAULT 'live',
    idempotency_key TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS media_attachments (
    id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
    modality TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT,
    storage_uri TEXT,
    metadata_json TEXT,
    analysis_json TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    report_id TEXT REFERENCES citizen_reports(id) ON DELETE SET NULL,
    cluster_id TEXT NOT NULL,
    canonical_key TEXT,
    hazard_type TEXT NOT NULL DEFAULT 'general',
    urgency TEXT NOT NULL,
    priority_score REAL NOT NULL,
    verification_status TEXT NOT NULL,
    needs_verification INTEGER NOT NULL,
    location_verified INTEGER NOT NULL,
    lat REAL,
    lng REAL,
    people_count INTEGER,
    operator_notes TEXT,
    escalation_reason TEXT,
    merged_count INTEGER NOT NULL DEFAULT 1,
    data_origin TEXT NOT NULL DEFAULT 'live',
    pipeline_mode TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS incident_reports (
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, report_id)
  )`,
  `CREATE TABLE IF NOT EXISTS extracted_entities (
    id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES citizen_reports(id) ON DELETE CASCADE,
    incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    evidence_quote TEXT,
    confidence REAL NOT NULL,
    confidence_source TEXT NOT NULL DEFAULT 'deterministic_rule',
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS incident_events (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS verification_records (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    next_status TEXT NOT NULL,
    operator_notes TEXT,
    edits_json TEXT,
    linked_incident_ids_json TEXT NOT NULL DEFAULT '[]',
    escalation_reason TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS incident_links (
    id TEXT PRIMARY KEY,
    source_incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    target_incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    link_type TEXT NOT NULL,
    created_by TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (source_incident_id, target_incident_id, link_type)
  )`,
  `CREATE TABLE IF NOT EXISTS incident_clusters (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    canonical_location TEXT,
    lat REAL,
    lng REAL,
    hazard_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    incident_ids_json TEXT NOT NULL,
    report_count INTEGER NOT NULL,
    contradictions_json TEXT NOT NULL DEFAULT '[]',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS resource_inventory (
    id TEXT PRIMARY KEY,
    unit_name TEXT NOT NULL,
    team_type TEXT NOT NULL,
    category TEXT NOT NULL,
    base_location TEXT NOT NULL,
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    total_units INTEGER NOT NULL,
    available_units INTEGER NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS resource_recommendations (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    resource_id TEXT REFERENCES resource_inventory(id) ON DELETE SET NULL,
    team_type TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    priority INTEGER NOT NULL,
    distance_km REAL,
    rationale TEXT NOT NULL,
    requires_operator_approval INTEGER NOT NULL CHECK (requires_operator_approval = 1),
    approval_status TEXT NOT NULL DEFAULT 'pending_approval',
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS operator_actions (
    id TEXT PRIMARY KEY,
    incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    request_id TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    request_id TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS model_runs (
    id TEXT PRIMARY KEY,
    report_id TEXT,
    stage TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    modality TEXT NOT NULL,
    status TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    estimated_cost_usd REAL,
    error_reason TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS evaluation_results (
    id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    mode TEXT NOT NULL,
    total_cases INTEGER NOT NULL,
    urgency_accuracy REAL NOT NULL,
    critical_high_f1 REAL NOT NULL,
    hallucination_rate REAL NOT NULL,
    location_presence_accuracy REAL NOT NULL,
    report_json TEXT NOT NULL,
    evaluated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS outbox_events (
    id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_attempt_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS dlq_events (
    id TEXT PRIMARY KEY,
    outbox_event_id TEXT NOT NULL,
    topic TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    error_reason TEXT NOT NULL,
    failed_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT PRIMARY KEY,
    route TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents(cluster_id)`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_key_hazard ON incidents(canonical_key, hazard_type)`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(verification_status, urgency)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs(entity_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_outbox_status_next ON outbox_events(status, next_attempt_at)`,
  `CREATE INDEX IF NOT EXISTS idx_model_runs_created ON model_runs(created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_media_expires ON media_attachments(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at)`,
];

export function initSqliteSchema(db: DatabaseSync): void {
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  for (const stmt of SQLITE_SCHEMA_STATEMENTS) {
    db.exec(stmt);
  }
}
