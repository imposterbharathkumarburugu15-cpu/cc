import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import {
  AuditLogEntrySchema,
  DlqEventSchema,
  EvaluationComparisonEntrySchema,
  IncidentClusterSchema,
  IncidentLinkSchema,
  IncidentRecordSchema,
  ModelRunRecordSchema,
  OutboxEventSchema,
  ResourceInventoryItemSchema,
  ResourceRecommendationRecordSchema,
  VerificationRecordSchema,
  type AuditLogEntry,
  type DlqEvent,
  type EvaluationComparisonEntry,
  type IncidentCluster,
  type IncidentLink,
  type IncidentRecord,
  type MediaAnalysisResult,
  type MediaAttachmentInput,
  type ModelRunRecord,
  type OutboxEvent,
  type ResourceInventoryItem,
  type ResourceRecommendationRecord,
  type TrustMetricsReport,
  type UserRole,
  type VerificationRecord,
} from '../../shared/index.js';
import {
  initSqliteSchema,
  type CitizenReportInput,
  type CrisisRepository,
  type DbStatus,
  type IdempotencyRecord,
  type OutboxEnqueueInput,
  type PurgeResult,
  type QueueDepthSnapshot,
  type StoredLocationRow,
  type StoredUserRecord,
} from './schema.js';

export interface SqliteRepositoryOptions {
  dbPath?: string;
  spillPath?: string;
  maxRetries?: number;
  retryBackoffMs?: readonly number[];
  maxInMemorySpillRing?: number;
}

type SpillRecord =
  | {
      opId: string;
      kind: 'citizen_report';
      createdAt: string;
      payload: CitizenReportInput;
    }
  | {
      opId: string;
      kind: 'upsert_incident';
      createdAt: string;
      payload: {
        record: IncidentRecord;
        canonicalKey: string | null;
        hazardCategory: string;
      };
    }
  | {
      opId: string;
      kind: 'merge_incident';
      createdAt: string;
      payload: {
        existing: IncidentRecord;
        incoming: IncidentRecord;
        canonicalKey: string | null;
        hazardCategory: string;
      };
    }
  | {
      opId: string;
      kind: 'verification_mutation';
      createdAt: string;
      payload: {
        incident: IncidentRecord;
        canonicalKey: string | null;
        hazardCategory: string;
        verificationRecord: VerificationRecord;
        auditLog: AuditLogEntry;
        links?: IncidentLink[];
      };
    }
  | {
      opId: string;
      kind: 'audit_log';
      createdAt: string;
      payload: AuditLogEntry;
    }
  | {
      opId: string;
      kind: 'outbox_enqueue';
      createdAt: string;
      payload: OutboxEvent;
    };

const TRANSIENT_SQLITE_ERROR_RE =
  /SQLITE_BUSY|database is locked|database table is locked|SQLITE_LOCKED|SQLITE_IOERR|busy/i;

function isTransientSqliteError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return TRANSIENT_SQLITE_ERROR_RE.test(msg);
}

function sleepSyncWithJitter(baseMs: number): void {
  if (baseMs <= 0) return;
  const jitter = Math.floor(Math.random() * Math.max(4, Math.round(baseMs * 0.25)));
  const total = baseMs + jitter;
  const arr = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(arr, 0, 0, total);
}

function ensureParentDir(filePath: string): void {
  if (filePath === ':memory:') return;
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
}

export class SqliteRepository implements CrisisRepository {
  readonly backend = 'sqlite' as const;
  readonly configured = true;

  private db: DatabaseSync | null = null;
  private readonly dbPath: string;
  private readonly spillPath: string;
  private readonly maxRetries: number;
  private readonly retryBackoffMs: readonly number[];
  private readonly maxInMemorySpillRing: number;
  private readonly spillRing: SpillRecord[] = [];
  private dbStatus: DbStatus = 'healthy';
  private forcedUnavailable = false;

  constructor(options: SqliteRepositoryOptions = {}) {
    this.dbPath =
      options.dbPath ??
      (process.env.DATABASE_PATH?.trim() || './data/crisissense.db');
    this.spillPath =
      options.spillPath ??
      (process.env.RECOVERY_SPILL_PATH?.trim() ||
        (this.dbPath === ':memory:'
          ? path.join(process.cwd(), 'data', `recovery-${crypto.randomUUID()}.jsonl`)
          : './data/recovery-events.jsonl'));
    this.maxRetries = options.maxRetries ?? 3;
    this.retryBackoffMs = options.retryBackoffMs ?? [50, 150];
    this.maxInMemorySpillRing = options.maxInMemorySpillRing ?? 1000;
    this.openAndInit();
  }

  private openAndInit(): void {
    try {
      ensureParentDir(this.dbPath);
      const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
      initSqliteSchema(db);
      this.db = db;
      this.dbStatus = this.getSpillPendingCount() > 0 ? 'degraded' : 'healthy';
    } catch {
      this.db = null;
      this.dbStatus = 'unavailable';
    }
  }

  /** Test/fault-injection hook to simulate DB unavailability and verify JSONL spill & replay. */
  setSimulatedUnavailable(unavailable: boolean): void {
    this.forcedUnavailable = unavailable;
    if (unavailable) {
      this.dbStatus = 'unavailable';
    } else {
      if (!this.db || !this.db.isOpen) {
        this.openAndInit();
      }
      this.dbStatus = this.getSpillPendingCount() > 0 ? 'degraded' : 'healthy';
    }
  }

  getDbStatus(): DbStatus {
    if (this.forcedUnavailable || !this.db || !this.db.isOpen) {
      return 'unavailable';
    }
    if (this.getSpillPendingCount() > 0) {
      return 'degraded';
    }
    return this.dbStatus;
  }

  getSpillPendingCount(): number {
    if (!fs.existsSync(this.spillPath)) {
      return this.spillRing.length;
    }
    try {
      const raw = fs.readFileSync(this.spillPath, 'utf8');
      const lines = raw
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      return lines.length;
    } catch {
      return this.spillRing.length;
    }
  }

  getSpillRingSnapshot(): readonly SpillRecord[] {
    return [...this.spillRing];
  }

  close(): void {
    if (this.db && this.db.isOpen) {
      this.db.close();
    }
    this.db = null;
  }

  private getOpenDb(): DatabaseSync {
    if (this.forcedUnavailable) {
      throw new Error('Database connection unavailable (simulated)');
    }
    if (!this.db || !this.db.isOpen) {
      this.openAndInit();
    }
    if (!this.db || !this.db.isOpen) {
      throw new Error('SQLite database is unavailable');
    }
    return this.db;
  }

  private runWithRetry<T>(fn: (db: DatabaseSync) => T): T {
    let lastErr: unknown;
    for (let attempt = 1; attempt <= this.maxRetries; attempt += 1) {
      try {
        const db = this.getOpenDb();
        const result = fn(db);
        this.dbStatus = this.getSpillPendingCount() > 0 ? 'degraded' : 'healthy';
        return result;
      } catch (err) {
        lastErr = err;
        if (!isTransientSqliteError(err) || attempt === this.maxRetries) {
          break;
        }
        const delayMs =
          this.retryBackoffMs[Math.min(attempt - 1, this.retryBackoffMs.length - 1)] ??
          150;
        sleepSyncWithJitter(delayMs);
      }
    }
    throw lastErr;
  }

  private runInTransaction<T>(fn: (db: DatabaseSync) => T): T {
    return this.runWithRetry((db) => {
      db.exec('BEGIN IMMEDIATE;');
      try {
        const result = fn(db);
        db.exec('COMMIT;');
        return result;
      } catch (err) {
        try {
          if (db.isTransaction) db.exec('ROLLBACK;');
        } catch {
          // ignore rollback error
        }
        throw err;
      }
    });
  }

  private spillRecord(record: SpillRecord): void {
    this.dbStatus = 'unavailable';
    this.spillRing.push(record);
    if (this.spillRing.length > this.maxInMemorySpillRing) {
      this.spillRing.shift();
    }
    ensureParentDir(this.spillPath);
    const line = `${JSON.stringify(record)}\n`;
    fs.appendFileSync(this.spillPath, line, { encoding: 'utf8', flag: 'a' });
  }

  async replaySpill(): Promise<{ replayed: number; remaining: number }> {
    if (this.forcedUnavailable) {
      return { replayed: 0, remaining: this.getSpillPendingCount() };
    }
    if (!fs.existsSync(this.spillPath)) {
      this.spillRing.length = 0;
      this.dbStatus = 'healthy';
      return { replayed: 0, remaining: 0 };
    }

    const raw = fs.readFileSync(this.spillPath, 'utf8');
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    if (lines.length === 0) {
      fs.rmSync(this.spillPath, { force: true });
      this.spillRing.length = 0;
      this.dbStatus = 'healthy';
      return { replayed: 0, remaining: 0 };
    }

    const failedLines: string[] = [];
    let replayed = 0;

    for (const line of lines) {
      try {
        const rec = JSON.parse(line) as SpillRecord;
        this.applySpillRecord(rec);
        replayed += 1;
      } catch {
        failedLines.push(line);
      }
    }

    if (failedLines.length === 0) {
      fs.rmSync(this.spillPath, { force: true });
      this.spillRing.length = 0;
      this.dbStatus = 'healthy';
    } else {
      const tmpPath = `${this.spillPath}.tmp`;
      fs.writeFileSync(tmpPath, `${failedLines.join('\n')}\n`, 'utf8');
      fs.renameSync(tmpPath, this.spillPath);
      this.dbStatus = 'degraded';
    }

    return { replayed, remaining: failedLines.length };
  }

  private applySpillRecord(rec: SpillRecord): void {
    switch (rec.kind) {
      case 'citizen_report':
        this.saveCitizenReportInternal(rec.payload);
        break;
      case 'upsert_incident':
        this.upsertIncidentInternal(
          rec.payload.record,
          rec.payload.canonicalKey,
          rec.payload.hazardCategory,
        );
        break;
      case 'merge_incident':
        this.mergeIncidentInternal(
          rec.payload.existing,
          rec.payload.incoming,
          rec.payload.canonicalKey,
          rec.payload.hazardCategory,
        );
        break;
      case 'verification_mutation':
        this.saveVerificationMutationInternal(rec.payload);
        break;
      case 'audit_log':
        this.appendAuditLogInternal(rec.payload);
        break;
      case 'outbox_enqueue':
        this.insertOutboxEvent(rec.payload);
        break;
    }
  }

  upsertRole(role: {
    id: string;
    name: UserRole;
    permissions: string[];
  }): void {
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO roles (id, name, permissions_json, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(name) DO UPDATE SET
           permissions_json = excluded.permissions_json`,
      ).run(role.id, role.name, JSON.stringify(role.permissions), now);
    });
  }

  upsertUser(user: {
    id: string;
    username: string;
    displayName: string;
    role: UserRole;
    tokenHash: string;
    active?: boolean;
  }): void {
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO users (id, username, display_name, role_name, token_hash, active, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(username) DO UPDATE SET
           display_name = excluded.display_name,
           role_name = excluded.role_name,
           token_hash = excluded.token_hash,
           active = excluded.active`,
      ).run(
        user.id,
        user.username,
        user.displayName,
        user.role,
        user.tokenHash,
        user.active === false ? 0 : 1,
        now,
      );
    });
  }

  findUserByTokenHash(tokenHash: string): StoredUserRecord | null {
    return this.runWithRetry((db) => {
      const row = db
        .prepare(
          `SELECT id, username, display_name, role_name
           FROM users
           WHERE token_hash = ? AND active = 1
           LIMIT 1`,
        )
        .get(tokenHash) as
        | {
            id: string;
            username: string;
            display_name: string;
            role_name: UserRole;
          }
        | undefined;
      if (!row) return null;
      return {
        id: row.id,
        username: row.username,
        displayName: row.display_name,
        role: row.role_name,
      };
    });
  }

  upsertLocation(loc: {
    canonicalKey: string;
    name: string;
    district: string;
    lat: number;
    lng: number;
    aliases: string[];
    category?: string;
    verifiedAt?: string;
  }): void {
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO locations (canonical_key, name, district, lat, lng, aliases_json, category, verified_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(canonical_key) DO UPDATE SET
           name = excluded.name,
           district = excluded.district,
           lat = excluded.lat,
           lng = excluded.lng,
           aliases_json = excluded.aliases_json,
           category = excluded.category,
           verified_at = excluded.verified_at`,
      ).run(
        loc.canonicalKey,
        loc.name,
        loc.district,
        loc.lat,
        loc.lng,
        JSON.stringify(loc.aliases),
        loc.category ?? 'gazetteer',
        loc.verifiedAt ?? now,
        now,
      );
    });
  }

  listLocations(): StoredLocationRow[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT canonical_key, name, district, lat, lng, aliases_json
           FROM locations
           ORDER BY name ASC`,
        )
        .all() as Array<{
        canonical_key: string;
        name: string;
        district: string;
        lat: number;
        lng: number;
        aliases_json: string;
      }>;
      return rows.map((row) => ({
        canonicalKey: row.canonical_key,
        name: row.name,
        district: row.district,
        lat: row.lat,
        lng: row.lng,
        aliases: JSON.parse(row.aliases_json) as string[],
      }));
    });
  }

  upsertResourceInventory(item: ResourceInventoryItem): void {
    const parsed = ResourceInventoryItemSchema.parse(item);
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO resource_inventory (
           id, unit_name, team_type, category, base_location, lat, lng,
           total_units, available_units, status, updated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           unit_name = excluded.unit_name,
           team_type = excluded.team_type,
           category = excluded.category,
           base_location = excluded.base_location,
           lat = excluded.lat,
           lng = excluded.lng,
           total_units = excluded.total_units,
           available_units = excluded.available_units,
           status = excluded.status,
           updated_at = excluded.updated_at`,
      ).run(
        parsed.id,
        parsed.unitName,
        parsed.teamType,
        parsed.category,
        parsed.baseLocation,
        parsed.coordinates.lat,
        parsed.coordinates.lng,
        parsed.totalUnits,
        parsed.availableUnits,
        parsed.status,
        now,
      );
    });
  }

  listResourceInventory(): ResourceInventoryItem[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, unit_name, team_type, category, base_location, lat, lng,
                  total_units, available_units, status
           FROM resource_inventory
           ORDER BY unit_name ASC`,
        )
        .all() as Array<{
        id: string;
        unit_name: string;
        team_type: string;
        category: ResourceInventoryItem['category'];
        base_location: string;
        lat: number;
        lng: number;
        total_units: number;
        available_units: number;
        status: ResourceInventoryItem['status'];
      }>;
      return rows.map((row) =>
        ResourceInventoryItemSchema.parse({
          id: row.id,
          unitName: row.unit_name,
          teamType: row.team_type,
          category: row.category,
          baseLocation: row.base_location,
          coordinates: { lat: row.lat, lng: row.lng },
          totalUnits: row.total_units,
          availableUnits: row.available_units,
          status: row.status,
        }),
      );
    });
  }

  saveCitizenReport(report: CitizenReportInput): void {
    try {
      this.saveCitizenReportInternal(report);
    } catch {
      this.spillRecord({
        opId: `report:${report.id}`,
        kind: 'citizen_report',
        createdAt: new Date().toISOString(),
        payload: report,
      });
    }
  }

  private saveCitizenReportInternal(report: CitizenReportInput): void {
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO citizen_reports (
           id, raw_masked_text, source, language, pii_metadata_json,
           security_flags_json, data_origin, idempotency_key, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           raw_masked_text = excluded.raw_masked_text,
           language = excluded.language,
           pii_metadata_json = excluded.pii_metadata_json,
           security_flags_json = excluded.security_flags_json`,
      ).run(
        report.id,
        report.maskedText,
        report.source,
        report.language,
        JSON.stringify(report.piiMetadata),
        JSON.stringify(report.securityFlags),
        report.dataOrigin ?? 'live',
        report.idempotencyKey ?? null,
        report.createdAt,
      );
    });
  }

  saveMediaAttachment(
    attachment: MediaAttachmentInput & {
      reportId: string;
      analysis?: MediaAnalysisResult | null;
      expiresAt?: string | null;
    },
  ): void {
    const id = attachment.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO media_attachments (
           id, report_id, modality, filename, mime_type, size_bytes,
           sha256, storage_uri, metadata_json, analysis_json, created_at, expires_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           storage_uri = excluded.storage_uri,
           analysis_json = excluded.analysis_json`,
      ).run(
        id,
        attachment.reportId,
        attachment.modality,
        attachment.filename,
        attachment.mimeType,
        attachment.sizeBytes,
        attachment.sha256 ?? null,
        attachment.storageUri ?? null,
        attachment.metadata ? JSON.stringify(attachment.metadata) : null,
        attachment.analysis ? JSON.stringify(attachment.analysis) : null,
        now,
        attachment.expiresAt ?? null,
      );
    });
  }

  listExpiredMedia(
    nowIso: string,
  ): Array<{ id: string; storageUri: string | null }> {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, storage_uri
           FROM media_attachments
           WHERE expires_at IS NOT NULL AND expires_at <= ?`,
        )
        .all(nowIso) as Array<{ id: string; storage_uri: string | null }>;
      return rows.map((r) => ({ id: r.id, storageUri: r.storage_uri }));
    });
  }

  deleteExpiredMediaRecords(nowIso: string): number {
    return this.runWithRetry((db) => {
      const res = db
        .prepare(
          `DELETE FROM media_attachments
           WHERE expires_at IS NOT NULL AND expires_at <= ?`,
        )
        .run(nowIso);
      return Number(res.changes);
    });
  }

  upsertIncident(
    record: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void {
    try {
      this.upsertIncidentInternal(record, canonicalKey, hazardCategory);
    } catch {
      this.spillRecord({
        opId: `upsert:${record.id}:${record.updatedAt}`,
        kind: 'upsert_incident',
        createdAt: new Date().toISOString(),
        payload: { record, canonicalKey, hazardCategory },
      });
    }
  }

  private upsertIncidentStatement(
    db: DatabaseSync,
    record: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void {
    let reportIdForFk: string | null = record.reportId ?? null;
    if (reportIdForFk) {
      const exists = db
        .prepare('SELECT 1 FROM citizen_reports WHERE id = ? LIMIT 1')
        .get(reportIdForFk);
      if (!exists) {
        reportIdForFk = null;
      }
    }

    db.prepare(
      `INSERT INTO incidents (
         id, report_id, cluster_id, canonical_key, hazard_type, urgency,
         priority_score, verification_status, needs_verification, location_verified,
         lat, lng, people_count, operator_notes, escalation_reason, merged_count,
         data_origin, pipeline_mode, record_json, created_at, updated_at
       )
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         cluster_id = excluded.cluster_id,
         canonical_key = excluded.canonical_key,
         hazard_type = excluded.hazard_type,
         urgency = excluded.urgency,
         priority_score = excluded.priority_score,
         verification_status = excluded.verification_status,
         needs_verification = excluded.needs_verification,
         location_verified = excluded.location_verified,
         lat = excluded.lat,
         lng = excluded.lng,
         people_count = excluded.people_count,
         operator_notes = excluded.operator_notes,
         escalation_reason = excluded.escalation_reason,
         merged_count = excluded.merged_count,
         data_origin = excluded.data_origin,
         pipeline_mode = excluded.pipeline_mode,
         record_json = excluded.record_json,
         updated_at = excluded.updated_at`,
    ).run(
      record.id,
      reportIdForFk,
      record.clusterId,
      canonicalKey,
      record.hazardType ?? record.extracted.hazardType ?? hazardCategory,
      record.extracted.urgency,
      record.priorityScore,
      record.verificationStatus,
      record.needsVerification ? 1 : 0,
      record.extracted.locationVerified ? 1 : 0,
      record.extracted.coordinates?.lat ?? null,
      record.extracted.coordinates?.lng ?? null,
      record.extracted.peopleCount ?? null,
      record.operatorNotes ?? null,
      record.escalationReason ?? null,
      record.mergedCount,
      record.dataOrigin ?? 'live',
      record.pipelineMode,
      JSON.stringify(record),
      record.createdAt,
      record.updatedAt,
    );

    if (reportIdForFk) {
      db.prepare(
        `INSERT OR IGNORE INTO incident_reports (incident_id, report_id, linked_at)
         VALUES (?, ?, ?)`,
      ).run(record.id, reportIdForFk, record.updatedAt);
    }
  }

  private upsertIncidentInternal(
    record: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void {
    this.runInTransaction((db) => {
      this.upsertIncidentStatement(db, record, canonicalKey, hazardCategory);
      db.prepare(
        `INSERT INTO incident_events (id, incident_id, event_type, actor_id, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).run(
        crypto.randomUUID(),
        record.id,
        'incident_upserted',
        'system',
        JSON.stringify({
          clusterId: record.clusterId,
          urgency: record.extracted.urgency,
          mergedCount: record.mergedCount,
        }),
        record.updatedAt,
      );
    });
  }

  mergeIncidentTransactional(
    existing: IncidentRecord,
    incoming: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void {
    try {
      this.mergeIncidentInternal(
        existing,
        incoming,
        canonicalKey,
        hazardCategory,
      );
    } catch {
      this.spillRecord({
        opId: `merge:${existing.id}:${incoming.id}:${existing.updatedAt}`,
        kind: 'merge_incident',
        createdAt: new Date().toISOString(),
        payload: { existing, incoming, canonicalKey, hazardCategory },
      });
    }
  }

  private mergeIncidentInternal(
    existing: IncidentRecord,
    incoming: IncidentRecord,
    canonicalKey: string | null,
    hazardCategory: string,
  ): void {
    this.runInTransaction((db) => {
      this.upsertIncidentStatement(db, existing, canonicalKey, hazardCategory);
      if (incoming.reportId) {
        const exists = db
          .prepare('SELECT 1 FROM citizen_reports WHERE id = ? LIMIT 1')
          .get(incoming.reportId);
        if (exists) {
          db.prepare(
            `INSERT OR IGNORE INTO incident_reports (incident_id, report_id, linked_at)
             VALUES (?, ?, ?)`,
          ).run(existing.id, incoming.reportId, existing.updatedAt);
        }
      }
      db.prepare(
        `INSERT INTO incident_events (id, incident_id, event_type, actor_id, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).run(
        crypto.randomUUID(),
        existing.id,
        'incident_merged',
        'deduper',
        JSON.stringify({
          incomingId: incoming.id,
          mergedCount: existing.mergedCount,
          clusterId: existing.clusterId,
        }),
        existing.updatedAt,
      );
    });
  }

  getIncidentById(id: string): IncidentRecord | null {
    return this.runWithRetry((db) => {
      const row = db
        .prepare('SELECT record_json FROM incidents WHERE id = ? LIMIT 1')
        .get(id) as { record_json: string } | undefined;
      if (!row) return null;
      return IncidentRecordSchema.parse(JSON.parse(row.record_json));
    });
  }

  listIncidents(): Array<{
    record: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
  }> {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT record_json, canonical_key, hazard_type
           FROM incidents
           ORDER BY priority_score DESC, created_at DESC`,
        )
        .all() as Array<{
        record_json: string;
        canonical_key: string | null;
        hazard_type: string;
      }>;
      return rows.map((row) => ({
        record: IncidentRecordSchema.parse(JSON.parse(row.record_json)),
        canonicalKey: row.canonical_key,
        hazardCategory: row.hazard_type,
      }));
    });
  }

  deleteAllIncidents(): void {
    this.runInTransaction((db) => {
      db.exec('DELETE FROM incident_links;');
      db.exec('DELETE FROM verification_records;');
      db.exec('DELETE FROM resource_recommendations;');
      db.exec('DELETE FROM incident_events;');
      db.exec('DELETE FROM extracted_entities;');
      db.exec('DELETE FROM incident_reports;');
      db.exec('DELETE FROM incident_clusters;');
      db.exec('DELETE FROM incidents;');
    });
  }

  saveVerificationMutation(params: {
    incident: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
    verificationRecord: VerificationRecord;
    auditLog: AuditLogEntry;
    links?: IncidentLink[];
  }): void {
    const validatedParams = {
      ...params,
      verificationRecord: VerificationRecordSchema.parse(
        params.verificationRecord,
      ),
      auditLog: AuditLogEntrySchema.parse(params.auditLog),
      links: params.links?.map((link) => IncidentLinkSchema.parse(link)),
    };
    try {
      this.saveVerificationMutationInternal(validatedParams);
    } catch {
      this.spillRecord({
        opId: `verify:${validatedParams.verificationRecord.id}`,
        kind: 'verification_mutation',
        createdAt: new Date().toISOString(),
        payload: validatedParams,
      });
    }
  }

  private saveVerificationMutationInternal(params: {
    incident: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
    verificationRecord: VerificationRecord;
    auditLog: AuditLogEntry;
    links?: IncidentLink[];
  }): void {
    const vr = VerificationRecordSchema.parse(params.verificationRecord);
    const audit = AuditLogEntrySchema.parse(params.auditLog);

    this.runInTransaction((db) => {
      this.upsertIncidentStatement(
        db,
        params.incident,
        params.canonicalKey,
        params.hazardCategory,
      );

      db.prepare(
        `INSERT INTO verification_records (
           id, incident_id, actor_id, actor_role, action, previous_status,
           next_status, operator_notes, edits_json, linked_incident_ids_json,
           escalation_reason, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO NOTHING`,
      ).run(
        vr.id,
        vr.incidentId,
        vr.actorId,
        vr.actorRole,
        vr.action,
        vr.previousStatus,
        vr.nextStatus,
        vr.operatorNotes,
        vr.edits ? JSON.stringify(vr.edits) : null,
        JSON.stringify(vr.linkedIncidentIds),
        vr.escalationReason,
        vr.createdAt,
      );

      db.prepare(
        `INSERT INTO operator_actions (
           id, incident_id, actor_id, actor_role, action_type, payload_json, request_id, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        crypto.randomUUID(),
        vr.incidentId,
        vr.actorId,
        vr.actorRole,
        vr.action,
        JSON.stringify({
          previousStatus: vr.previousStatus,
          nextStatus: vr.nextStatus,
          linkedIncidentIds: vr.linkedIncidentIds,
          escalationReason: vr.escalationReason,
        }),
        audit.requestId,
        vr.createdAt,
      );

      db.prepare(
        `INSERT INTO incident_events (id, incident_id, event_type, actor_id, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).run(
        crypto.randomUUID(),
        vr.incidentId,
        `verification_${vr.action}`,
        vr.actorId,
        JSON.stringify({
          previousStatus: vr.previousStatus,
          nextStatus: vr.nextStatus,
        }),
        vr.createdAt,
      );

      if (params.links && params.links.length > 0) {
        const checkTarget = db.prepare(
          'SELECT 1 FROM incidents WHERE id = ? LIMIT 1',
        );
        const insertLink = db.prepare(
          `INSERT OR IGNORE INTO incident_links (
             id, source_incident_id, target_incident_id, link_type, created_by, notes, created_at
           )
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const rawLink of params.links) {
          const link = IncidentLinkSchema.parse(rawLink);
          const sourceExists = checkTarget.get(link.sourceIncidentId);
          const targetExists = checkTarget.get(link.targetIncidentId);
          if (sourceExists && targetExists) {
            insertLink.run(
              link.id,
              link.sourceIncidentId,
              link.targetIncidentId,
              link.linkType,
              link.createdBy,
              link.notes,
              link.createdAt,
            );
          }
        }
      }

      this.insertAuditLogStatement(db, audit);
    });
  }

  listVerificationRecords(incidentId?: string): VerificationRecord[] {
    return this.runWithRetry((db) => {
      const sql = incidentId
        ? `SELECT id, incident_id, actor_id, actor_role, action, previous_status,
                  next_status, operator_notes, edits_json, linked_incident_ids_json,
                  escalation_reason, created_at
           FROM verification_records
           WHERE incident_id = ?
           ORDER BY created_at DESC`
        : `SELECT id, incident_id, actor_id, actor_role, action, previous_status,
                  next_status, operator_notes, edits_json, linked_incident_ids_json,
                  escalation_reason, created_at
           FROM verification_records
           ORDER BY created_at DESC`;
      const rows = (
        incidentId ? db.prepare(sql).all(incidentId) : db.prepare(sql).all()
      ) as Array<{
        id: string;
        incident_id: string;
        actor_id: string;
        actor_role: UserRole;
        action: VerificationRecord['action'];
        previous_status: VerificationRecord['previousStatus'];
        next_status: VerificationRecord['nextStatus'];
        operator_notes: string | null;
        edits_json: string | null;
        linked_incident_ids_json: string;
        escalation_reason: string | null;
        created_at: string;
      }>;

      return rows.map((row) =>
        VerificationRecordSchema.parse({
          id: row.id,
          incidentId: row.incident_id,
          actorId: row.actor_id,
          actorRole: row.actor_role,
          action: row.action,
          previousStatus: row.previous_status,
          nextStatus: row.next_status,
          operatorNotes: row.operator_notes,
          edits: row.edits_json
            ? (JSON.parse(row.edits_json) as Record<string, unknown>)
            : null,
          linkedIncidentIds: JSON.parse(
            row.linked_incident_ids_json,
          ) as string[],
          escalationReason: row.escalation_reason,
          createdAt: row.created_at,
        }),
      );
    });
  }

  listIncidentLinks(incidentId?: string): IncidentLink[] {
    return this.runWithRetry((db) => {
      const sql = incidentId
        ? `SELECT id, source_incident_id, target_incident_id, link_type, created_by, notes, created_at
           FROM incident_links
           WHERE source_incident_id = ? OR target_incident_id = ?
           ORDER BY created_at DESC`
        : `SELECT id, source_incident_id, target_incident_id, link_type, created_by, notes, created_at
           FROM incident_links
           ORDER BY created_at DESC`;
      const rows = (
        incidentId
          ? db.prepare(sql).all(incidentId, incidentId)
          : db.prepare(sql).all()
      ) as Array<{
        id: string;
        source_incident_id: string;
        target_incident_id: string;
        link_type: IncidentLink['linkType'];
        created_by: string;
        notes: string | null;
        created_at: string;
      }>;
      return rows.map((r) =>
        IncidentLinkSchema.parse({
          id: r.id,
          sourceIncidentId: r.source_incident_id,
          targetIncidentId: r.target_incident_id,
          linkType: r.link_type,
          createdBy: r.created_by,
          notes: r.notes,
          createdAt: r.created_at,
        }),
      );
    });
  }

  upsertIncidentCluster(cluster: IncidentCluster): void {
    const parsed = IncidentClusterSchema.parse(cluster);
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO incident_clusters (
           id, title, canonical_location, lat, lng, hazard_type, severity,
           incident_ids_json, report_count, contradictions_json,
           first_seen_at, last_seen_at, status, updated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title,
           canonical_location = excluded.canonical_location,
           lat = excluded.lat,
           lng = excluded.lng,
           hazard_type = excluded.hazard_type,
           severity = excluded.severity,
           incident_ids_json = excluded.incident_ids_json,
           report_count = excluded.report_count,
           contradictions_json = excluded.contradictions_json,
           last_seen_at = excluded.last_seen_at,
           status = excluded.status,
           updated_at = excluded.updated_at`,
      ).run(
        parsed.id,
        parsed.title,
        parsed.canonicalLocation,
        parsed.coordinates?.lat ?? null,
        parsed.coordinates?.lng ?? null,
        parsed.hazardType,
        parsed.severity,
        JSON.stringify(parsed.incidentIds),
        parsed.reportCount,
        JSON.stringify(parsed.contradictions),
        parsed.firstSeenAt,
        parsed.lastSeenAt,
        parsed.status,
        now,
      );
    });
  }

  listIncidentClusters(): IncidentCluster[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, title, canonical_location, lat, lng, hazard_type, severity,
                  incident_ids_json, report_count, contradictions_json,
                  first_seen_at, last_seen_at, status
           FROM incident_clusters
           ORDER BY report_count DESC, last_seen_at DESC`,
        )
        .all() as Array<{
        id: string;
        title: string;
        canonical_location: string | null;
        lat: number | null;
        lng: number | null;
        hazard_type: string;
        severity: IncidentCluster['severity'];
        incident_ids_json: string;
        report_count: number;
        contradictions_json: string;
        first_seen_at: string;
        last_seen_at: string;
        status: IncidentCluster['status'];
      }>;
      return rows.map((row) =>
        IncidentClusterSchema.parse({
          id: row.id,
          title: row.title,
          canonicalLocation: row.canonical_location,
          coordinates:
            row.lat !== null && row.lng !== null
              ? { lat: row.lat, lng: row.lng }
              : null,
          hazardType: row.hazard_type,
          severity: row.severity,
          incidentIds: JSON.parse(row.incident_ids_json) as string[],
          reportCount: row.report_count,
          contradictions: JSON.parse(row.contradictions_json) as string[],
          firstSeenAt: row.first_seen_at,
          lastSeenAt: row.last_seen_at,
          status: row.status,
        }),
      );
    });
  }

  saveResourceRecommendations(
    incidentId: string,
    recs: ResourceRecommendationRecord[],
  ): void {
    this.runInTransaction((db) => {
      db.prepare(
        'DELETE FROM resource_recommendations WHERE incident_id = ?',
      ).run(incidentId);
      const insert = db.prepare(
        `INSERT INTO resource_recommendations (
           id, incident_id, resource_id, team_type, resources_json, priority,
           distance_km, rationale, requires_operator_approval, approval_status, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
      );
      for (const rawRec of recs) {
        const rec = ResourceRecommendationRecordSchema.parse(rawRec);
        insert.run(
          rec.id,
          incidentId,
          rec.resourceId,
          rec.teamType,
          JSON.stringify(rec.resources),
          rec.priority,
          rec.distanceKm,
          rec.rationale,
          rec.approvalStatus,
          rec.createdAt,
        );
      }
    });
  }

  listResourceRecommendations(
    incidentId?: string,
  ): ResourceRecommendationRecord[] {
    return this.runWithRetry((db) => {
      const sql = incidentId
        ? `SELECT id, incident_id, resource_id, team_type, resources_json, priority,
                  distance_km, rationale, approval_status, created_at
           FROM resource_recommendations
           WHERE incident_id = ?
           ORDER BY priority ASC`
        : `SELECT id, incident_id, resource_id, team_type, resources_json, priority,
                  distance_km, rationale, approval_status, created_at
           FROM resource_recommendations
           ORDER BY created_at DESC, priority ASC`;
      const rows = (
        incidentId ? db.prepare(sql).all(incidentId) : db.prepare(sql).all()
      ) as Array<{
        id: string;
        incident_id: string;
        resource_id: string | null;
        team_type: string;
        resources_json: string;
        priority: number;
        distance_km: number | null;
        rationale: string;
        approval_status: ResourceRecommendationRecord['approvalStatus'];
        created_at: string;
      }>;
      return rows.map((row) =>
        ResourceRecommendationRecordSchema.parse({
          id: row.id,
          incidentId: row.incident_id,
          resourceId: row.resource_id,
          teamType: row.team_type,
          resources: JSON.parse(row.resources_json) as string[],
          priority: row.priority,
          distanceKm: row.distance_km,
          rationale: row.rationale,
          requiresOperatorApproval: true,
          approvalStatus: row.approval_status,
          createdAt: row.created_at,
        }),
      );
    });
  }

  private insertAuditLogStatement(
    db: DatabaseSync,
    entry: AuditLogEntry,
  ): void {
    db.prepare(
      `INSERT INTO audit_logs (
         id, actor_id, actor_role, action, entity_type, entity_id,
         details_json, request_id, created_at
       )
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO NOTHING`,
    ).run(
      entry.id,
      entry.actorId,
      entry.actorRole,
      entry.action,
      entry.entityType,
      entry.entityId,
      JSON.stringify(entry.details),
      entry.requestId,
      entry.createdAt,
    );
  }

  appendAuditLog(entry: AuditLogEntry): void {
    const parsed = AuditLogEntrySchema.parse(entry);
    try {
      this.appendAuditLogInternal(parsed);
    } catch {
      this.spillRecord({
        opId: `audit:${parsed.id}`,
        kind: 'audit_log',
        createdAt: new Date().toISOString(),
        payload: parsed,
      });
    }
  }

  private appendAuditLogInternal(entry: AuditLogEntry): void {
    this.runWithRetry((db) => {
      this.insertAuditLogStatement(db, entry);
    });
  }

  listAuditLogs(limit = 100, entityId?: string): AuditLogEntry[] {
    return this.runWithRetry((db) => {
      const sql = entityId
        ? `SELECT id, actor_id, actor_role, action, entity_type, entity_id,
                  details_json, request_id, created_at
           FROM audit_logs
           WHERE entity_id = ?
           ORDER BY created_at DESC
           LIMIT ?`
        : `SELECT id, actor_id, actor_role, action, entity_type, entity_id,
                  details_json, request_id, created_at
           FROM audit_logs
           ORDER BY created_at DESC
           LIMIT ?`;
      const rows = (
        entityId
          ? db.prepare(sql).all(entityId, limit)
          : db.prepare(sql).all(limit)
      ) as Array<{
        id: string;
        actor_id: string;
        actor_role: UserRole;
        action: string;
        entity_type: AuditLogEntry['entityType'];
        entity_id: string;
        details_json: string;
        request_id: string | null;
        created_at: string;
      }>;
      return rows.map((row) =>
        AuditLogEntrySchema.parse({
          id: row.id,
          actorId: row.actor_id,
          actorRole: row.actor_role,
          action: row.action,
          entityType: row.entity_type,
          entityId: row.entity_id,
          details: JSON.parse(row.details_json) as Record<string, unknown>,
          requestId: row.request_id,
          createdAt: row.created_at,
        }),
      );
    });
  }

  saveModelRun(run: ModelRunRecord): void {
    const parsed = ModelRunRecordSchema.parse(run);
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO model_runs (
           id, report_id, stage, provider, model_id, prompt_version, modality,
           status, latency_ms, input_tokens, output_tokens, estimated_cost_usd,
           error_reason, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        parsed.id,
        parsed.reportId,
        parsed.stage,
        parsed.provider,
        parsed.modelId,
        parsed.promptVersion,
        parsed.modality,
        parsed.status,
        parsed.latencyMs,
        parsed.inputTokens,
        parsed.outputTokens,
        parsed.estimatedCostUsd,
        parsed.errorReason,
        parsed.createdAt,
      );
    });
  }

  listModelRuns(limit = 100): ModelRunRecord[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, report_id, stage, provider, model_id, prompt_version, modality,
                  status, latency_ms, input_tokens, output_tokens, estimated_cost_usd,
                  error_reason, created_at
           FROM model_runs
           ORDER BY created_at DESC
           LIMIT ?`,
        )
        .all(limit) as Array<{
        id: string;
        report_id: string | null;
        stage: string;
        provider: string;
        model_id: string;
        prompt_version: string;
        modality: ModelRunRecord['modality'];
        status: ModelRunRecord['status'];
        latency_ms: number;
        input_tokens: number | null;
        output_tokens: number | null;
        estimated_cost_usd: number | null;
        error_reason: string | null;
        created_at: string;
      }>;
      return rows.map((row) =>
        ModelRunRecordSchema.parse({
          id: row.id,
          reportId: row.report_id,
          stage: row.stage,
          provider: row.provider,
          modelId: row.model_id,
          promptVersion: row.prompt_version,
          modality: row.modality,
          status: row.status,
          latencyMs: row.latency_ms,
          inputTokens: row.input_tokens,
          outputTokens: row.output_tokens,
          estimatedCostUsd: row.estimated_cost_usd,
          errorReason: row.error_reason,
          createdAt: row.created_at,
        }),
      );
    });
  }

  saveEvaluationResult(
    report: TrustMetricsReport & {
      id: string;
      modelId?: string;
      promptVersion?: string;
    },
  ): void {
    const modelId =
      report.modelId ??
      (report.mode === 'live' ? 'gemini-2.5-flash' : 'deterministic-v1');
    const promptVersion = report.promptVersion ?? 'v1.2.0';
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO evaluation_results (
           id, model_id, prompt_version, mode, total_cases, urgency_accuracy,
           critical_high_f1, hallucination_rate, location_presence_accuracy,
           report_json, evaluated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           report_json = excluded.report_json`,
      ).run(
        report.id,
        modelId,
        promptVersion,
        report.mode,
        report.totalCases,
        report.urgencyAccuracy,
        report.criticalHighF1,
        report.hallucinationRate,
        report.locationPresenceAccuracy,
        JSON.stringify(report),
        report.evaluatedAt,
      );
    });
  }

  listEvaluationResults(limit = 20): EvaluationComparisonEntry[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, model_id, prompt_version, mode, total_cases, urgency_accuracy,
                  critical_high_f1, hallucination_rate, location_presence_accuracy,
                  report_json, evaluated_at
           FROM evaluation_results
           ORDER BY evaluated_at DESC
           LIMIT ?`,
        )
        .all(limit) as Array<{
        id: string;
        model_id: string;
        prompt_version: string;
        mode: 'deterministic' | 'live';
        total_cases: number;
        urgency_accuracy: number;
        critical_high_f1: number;
        hallucination_rate: number;
        location_presence_accuracy: number;
        report_json: string;
        evaluated_at: string;
      }>;
      return rows.map((row) => {
        const parsedReport = JSON.parse(row.report_json) as TrustMetricsReport;
        return EvaluationComparisonEntrySchema.parse({
          id: row.id,
          modelId: row.model_id,
          promptVersion: row.prompt_version,
          mode: row.mode,
          totalCases: row.total_cases,
          urgencyAccuracy: row.urgency_accuracy,
          criticalHighF1: row.critical_high_f1,
          hallucinationRate: row.hallucination_rate,
          locationPresenceAccuracy: row.location_presence_accuracy,
          unsupportedClaimRate: parsedReport.unsupportedClaimRate,
          duplicatePrecision: parsedReport.duplicatePrecision,
          duplicateRecall: parsedReport.duplicateRecall,
          p50LatencyMs: parsedReport.p50LatencyMs,
          p95LatencyMs: parsedReport.p95LatencyMs,
          costPerReportUsd: parsedReport.costPerReportUsd,
          failureRate: parsedReport.modelFailureRate,
          evaluatedAt: row.evaluated_at,
        });
      });
    });
  }

  getIdempotencyRecord(key: string): IdempotencyRecord | null {
    return this.runWithRetry((db) => {
      const now = new Date().toISOString();
      const row = db
        .prepare(
          `SELECT key, route, request_hash, status_code, response_json, created_at, expires_at
           FROM idempotency_keys
           WHERE key = ? AND expires_at > ?
           LIMIT 1`,
        )
        .get(key, now) as
        | {
            key: string;
            route: string;
            request_hash: string;
            status_code: number;
            response_json: string;
            created_at: string;
            expires_at: string;
          }
        | undefined;
      if (!row) return null;
      return {
        key: row.key,
        route: row.route,
        requestHash: row.request_hash,
        statusCode: row.status_code,
        responseJson: row.response_json,
        createdAt: row.created_at,
        expiresAt: row.expires_at,
      };
    });
  }

  saveIdempotencyRecord(record: IdempotencyRecord): void {
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO idempotency_keys (
           key, route, request_hash, status_code, response_json, created_at, expires_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           status_code = excluded.status_code,
           response_json = excluded.response_json,
           expires_at = excluded.expires_at`,
      ).run(
        record.key,
        record.route,
        record.requestHash,
        record.statusCode,
        record.responseJson,
        record.createdAt,
        record.expiresAt,
      );
    });
  }

  enqueueOutboxEvent(input: OutboxEnqueueInput): OutboxEvent {
    const now = new Date().toISOString();
    const event = OutboxEventSchema.parse({
      id: input.id ?? crypto.randomUUID(),
      topic: input.topic,
      eventType: input.eventType,
      payload: input.payload,
      status: 'pending',
      attempts: 0,
      maxAttempts: input.maxAttempts ?? 3,
      nextAttemptAt: input.nextAttemptAt ?? now,
      lastError: null,
      createdAt: now,
      updatedAt: now,
    });
    try {
      this.insertOutboxEvent(event);
    } catch {
      this.spillRecord({
        opId: `outbox:${event.id}`,
        kind: 'outbox_enqueue',
        createdAt: now,
        payload: event,
      });
    }
    return event;
  }

  private insertOutboxEvent(event: OutboxEvent): void {
    this.runWithRetry((db) => {
      db.prepare(
        `INSERT INTO outbox_events (
           id, topic, event_type, payload_json, status, attempts, max_attempts,
           next_attempt_at, last_error, created_at, updated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO NOTHING`,
      ).run(
        event.id,
        event.topic,
        event.eventType,
        JSON.stringify(event.payload),
        event.status,
        event.attempts,
        event.maxAttempts,
        event.nextAttemptAt,
        event.lastError,
        event.createdAt,
        event.updatedAt,
      );
    });
  }

  claimOutboxEvents(limit: number, nowIso = new Date().toISOString()): OutboxEvent[] {
    return this.runInTransaction((db) => {
      const candidates = db
        .prepare(
          `SELECT id, topic, event_type, payload_json, status, attempts, max_attempts,
                  next_attempt_at, last_error, created_at, updated_at
           FROM outbox_events
           WHERE status IN ('pending', 'failed') AND next_attempt_at <= ?
           ORDER BY created_at ASC
           LIMIT ?`,
        )
        .all(nowIso, limit) as Array<{
        id: string;
        topic: string;
        event_type: string;
        payload_json: string;
        status: OutboxEvent['status'];
        attempts: number;
        max_attempts: number;
        next_attempt_at: string;
        last_error: string | null;
        created_at: string;
        updated_at: string;
      }>;

      const updateStmt = db.prepare(
        `UPDATE outbox_events
         SET status = 'processing', attempts = attempts + 1, updated_at = ?
         WHERE id = ? AND status IN ('pending', 'failed')`,
      );

      const claimed: OutboxEvent[] = [];
      for (const row of candidates) {
        const res = updateStmt.run(nowIso, row.id);
        if (Number(res.changes) > 0) {
          claimed.push(
            OutboxEventSchema.parse({
              id: row.id,
              topic: row.topic,
              eventType: row.event_type,
              payload: JSON.parse(row.payload_json) as Record<string, unknown>,
              status: 'processing',
              attempts: row.attempts + 1,
              maxAttempts: row.max_attempts,
              nextAttemptAt: row.next_attempt_at,
              lastError: row.last_error,
              createdAt: row.created_at,
              updatedAt: nowIso,
            }),
          );
        }
      }
      return claimed;
    });
  }

  ackOutboxEvent(id: string): void {
    const now = new Date().toISOString();
    this.runWithRetry((db) => {
      db.prepare(
        `UPDATE outbox_events
         SET status = 'completed', updated_at = ?
         WHERE id = ?`,
      ).run(now, id);
    });
  }

  retryOrDlqOutboxEvent(
    id: string,
    errorReason: string,
    nextAttemptAt: string,
  ): { movedToDlq: boolean; event: OutboxEvent | null } {
    const now = new Date().toISOString();
    return this.runInTransaction((db) => {
      const row = db
        .prepare(
          `SELECT id, topic, event_type, payload_json, status, attempts, max_attempts,
                  next_attempt_at, last_error, created_at, updated_at
           FROM outbox_events
           WHERE id = ? LIMIT 1`,
        )
        .get(id) as
        | {
            id: string;
            topic: string;
            event_type: string;
            payload_json: string;
            status: OutboxEvent['status'];
            attempts: number;
            max_attempts: number;
            next_attempt_at: string;
            last_error: string | null;
            created_at: string;
            updated_at: string;
          }
        | undefined;

      if (!row) {
        return { movedToDlq: false, event: null };
      }

      const exhausted = row.attempts >= row.max_attempts;
      if (exhausted) {
        db.prepare(
          `UPDATE outbox_events
           SET status = 'dlq', last_error = ?, updated_at = ?
           WHERE id = ?`,
        ).run(errorReason, now, id);

        db.prepare(
          `INSERT INTO dlq_events (
             id, outbox_event_id, topic, event_type, payload_json, attempts, error_reason, failed_at
           )
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          crypto.randomUUID(),
          row.id,
          row.topic,
          row.event_type,
          row.payload_json,
          row.attempts,
          errorReason,
          now,
        );

        return {
          movedToDlq: true,
          event: OutboxEventSchema.parse({
            id: row.id,
            topic: row.topic,
            eventType: row.event_type,
            payload: JSON.parse(row.payload_json) as Record<string, unknown>,
            status: 'dlq',
            attempts: row.attempts,
            maxAttempts: row.max_attempts,
            nextAttemptAt: row.next_attempt_at,
            lastError: errorReason,
            createdAt: row.created_at,
            updatedAt: now,
          }),
        };
      }

      db.prepare(
        `UPDATE outbox_events
         SET status = 'failed', last_error = ?, next_attempt_at = ?, updated_at = ?
         WHERE id = ?`,
      ).run(errorReason, nextAttemptAt, now, id);

      return {
        movedToDlq: false,
        event: OutboxEventSchema.parse({
          id: row.id,
          topic: row.topic,
          eventType: row.event_type,
          payload: JSON.parse(row.payload_json) as Record<string, unknown>,
          status: 'failed',
          attempts: row.attempts,
          maxAttempts: row.max_attempts,
          nextAttemptAt,
          lastError: errorReason,
          createdAt: row.created_at,
          updatedAt: now,
        }),
      };
    });
  }

  listOutboxEvents(status?: OutboxEvent['status'], limit = 100): OutboxEvent[] {
    return this.runWithRetry((db) => {
      const sql = status
        ? `SELECT id, topic, event_type, payload_json, status, attempts, max_attempts,
                  next_attempt_at, last_error, created_at, updated_at
           FROM outbox_events
           WHERE status = ?
           ORDER BY created_at DESC
           LIMIT ?`
        : `SELECT id, topic, event_type, payload_json, status, attempts, max_attempts,
                  next_attempt_at, last_error, created_at, updated_at
           FROM outbox_events
           ORDER BY created_at DESC
           LIMIT ?`;
      const rows = (
        status ? db.prepare(sql).all(status, limit) : db.prepare(sql).all(limit)
      ) as Array<{
        id: string;
        topic: string;
        event_type: string;
        payload_json: string;
        status: OutboxEvent['status'];
        attempts: number;
        max_attempts: number;
        next_attempt_at: string;
        last_error: string | null;
        created_at: string;
        updated_at: string;
      }>;
      return rows.map((row) =>
        OutboxEventSchema.parse({
          id: row.id,
          topic: row.topic,
          eventType: row.event_type,
          payload: JSON.parse(row.payload_json) as Record<string, unknown>,
          status: row.status,
          attempts: row.attempts,
          maxAttempts: row.max_attempts,
          nextAttemptAt: row.next_attempt_at,
          lastError: row.last_error,
          createdAt: row.created_at,
          updatedAt: row.updated_at,
        }),
      );
    });
  }

  listDlqEvents(limit = 100): DlqEvent[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT id, outbox_event_id, topic, event_type, payload_json, attempts, error_reason, failed_at
           FROM dlq_events
           ORDER BY failed_at DESC
           LIMIT ?`,
        )
        .all(limit) as Array<{
        id: string;
        outbox_event_id: string;
        topic: string;
        event_type: string;
        payload_json: string;
        attempts: number;
        error_reason: string;
        failed_at: string;
      }>;
      return rows.map((row) =>
        DlqEventSchema.parse({
          id: row.id,
          outboxEventId: row.outbox_event_id,
          topic: row.topic,
          eventType: row.event_type,
          payload: JSON.parse(row.payload_json) as Record<string, unknown>,
          attempts: row.attempts,
          errorReason: row.error_reason,
          failedAt: row.failed_at,
        }),
      );
    });
  }

  getQueueDepth(): QueueDepthSnapshot {
    return this.runWithRetry((db) => {
      const counts = db
        .prepare(
          `SELECT status, COUNT(*) as cnt
           FROM outbox_events
           GROUP BY status`,
        )
        .all() as Array<{ status: string; cnt: number }>;
      const dlqRow = db
        .prepare('SELECT COUNT(*) as cnt FROM dlq_events')
        .get() as { cnt: number } | undefined;

      const byStatus = new Map<string, number>();
      for (const row of counts) {
        byStatus.set(row.status, Number(row.cnt));
      }
      const pending = byStatus.get('pending') ?? 0;
      const processing = byStatus.get('processing') ?? 0;
      const failed = byStatus.get('failed') ?? 0;
      const dlq = Number(dlqRow?.cnt ?? 0);
      return {
        pending,
        processing,
        failed,
        dlq,
        totalActive: pending + processing + failed,
      };
    });
  }

  purgeExpiredRecords(params: {
    modelRunCutoffIso: string;
    nowIso: string;
    simulationCutoffIso: string;
  }): PurgeResult {
    return this.runInTransaction((db) => {
      const modelRes = db
        .prepare('DELETE FROM model_runs WHERE created_at < ?')
        .run(params.modelRunCutoffIso);
      const idempRes = db
        .prepare('DELETE FROM idempotency_keys WHERE expires_at <= ?')
        .run(params.nowIso);
      const mediaRes = db
        .prepare(
          'DELETE FROM media_attachments WHERE expires_at IS NOT NULL AND expires_at <= ?',
        )
        .run(params.nowIso);
      const simRes = db
        .prepare(
          "DELETE FROM incidents WHERE data_origin = 'simulated' AND created_at < ?",
        )
        .run(params.simulationCutoffIso);

      return {
        modelRunsDeleted: Number(modelRes.changes),
        idempotencyDeleted: Number(idempRes.changes),
        expiredMediaDeleted: Number(mediaRes.changes),
        simulatedIncidentsDeleted: Number(simRes.changes),
      };
    });
  }

  /** Helper to run arbitrary read-only SQL checks in unit tests without leaking DatabaseSync internals. */
  listTableNames(): string[] {
    return this.runWithRetry((db) => {
      const rows = db
        .prepare(
          `SELECT name FROM sqlite_master
           WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
           ORDER BY name ASC`,
        )
        .all() as Array<{ name: string }>;
      return rows.map((r) => r.name);
    });
  }

  /** Helper to record extracted entities if needed by M3/tests. */
  saveExtractedEntities(
    reportId: string,
    incidentId: string | null,
    entities: Array<{
      entityType: string;
      entityValue: string;
      evidenceQuote?: string | null;
      confidence: number;
      confidenceSource: string;
    }>,
  ): void {
    const now = new Date().toISOString();
    this.runInTransaction((db) => {
      const stmt = db.prepare(
        `INSERT INTO extracted_entities (
           id, report_id, incident_id, entity_type, entity_value,
           evidence_quote, confidence, confidence_source, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const ent of entities) {
        stmt.run(
          crypto.randomUUID(),
          reportId,
          incidentId as SQLInputValue,
          ent.entityType,
          ent.entityValue,
          (ent.evidenceQuote ?? null) as SQLInputValue,
          ent.confidence,
          ent.confidenceSource,
          now,
        );
      }
    });
  }
}
