import type {
  AuditLogEntry,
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
import type {
  CitizenReportInput,
  CrisisRepository,
  DbStatus,
  IdempotencyRecord,
  OutboxEnqueueInput,
  PurgeResult,
  QueueDepthSnapshot,
  StoredLocationRow,
  StoredUserRecord,
} from './schema.js';

export interface PostgresRepositoryOptions {
  connectionString?: string;
  driverConnected?: boolean;
}

/**
 * PostgreSQL 16 + PostGIS + pgvector repository adapter.
 * Reports `configured: false` unless both `DATABASE_URL` and a live driver
 * bridge are supplied, ensuring it never pretends an unconfigured Postgres
 * connection is active.
 */
export class PostgresRepository implements CrisisRepository {
  readonly backend = 'postgres' as const;
  readonly configured: boolean;
  private readonly connectionString: string | null;

  constructor(options: PostgresRepositoryOptions = {}) {
    const conn =
      options.connectionString ?? (process.env.DATABASE_URL?.trim() || '');
    this.connectionString = conn || null;
    this.configured = Boolean(this.connectionString && options.driverConnected);
  }

  getConnectionSummary(): {
    configured: boolean;
    hasDatabaseUrl: boolean;
    migrationFile: string;
  } {
    return {
      configured: this.configured,
      hasDatabaseUrl: Boolean(this.connectionString),
      migrationFile: 'server/db/migrations/postgres_001_init.sql',
    };
  }

  private assertConfigured(operation: string): never {
    if (!this.connectionString) {
      throw new Error(
        `PostgresRepository.${operation}: DATABASE_URL is not configured.`,
      );
    }
    throw new Error(
      `PostgresRepository.${operation}: PostgreSQL driver is not wired in this runtime (configured=false). Apply server/db/migrations/postgres_001_init.sql and wire a pg pool, or use SqliteRepository.`,
    );
  }

  getDbStatus(): DbStatus {
    return this.configured ? 'healthy' : 'unavailable';
  }

  getSpillPendingCount(): number {
    return 0;
  }

  async replaySpill(): Promise<{ replayed: number; remaining: number }> {
    return { replayed: 0, remaining: 0 };
  }

  close(): void {
    // No-op when driver is not connected
  }

  upsertRole(_role: {
    id: string;
    name: UserRole;
    permissions: string[];
  }): void {
    this.assertConfigured('upsertRole');
  }

  upsertUser(_user: {
    id: string;
    username: string;
    displayName: string;
    role: UserRole;
    tokenHash: string;
    active?: boolean;
  }): void {
    this.assertConfigured('upsertUser');
  }

  findUserByTokenHash(_tokenHash: string): StoredUserRecord | null {
    this.assertConfigured('findUserByTokenHash');
  }

  upsertLocation(_loc: {
    canonicalKey: string;
    name: string;
    district: string;
    lat: number;
    lng: number;
    aliases: string[];
    category?: string;
    verifiedAt?: string;
  }): void {
    this.assertConfigured('upsertLocation');
  }

  listLocations(): StoredLocationRow[] {
    this.assertConfigured('listLocations');
  }

  upsertResourceInventory(_item: ResourceInventoryItem): void {
    this.assertConfigured('upsertResourceInventory');
  }

  listResourceInventory(): ResourceInventoryItem[] {
    this.assertConfigured('listResourceInventory');
  }

  saveCitizenReport(_report: CitizenReportInput): void {
    this.assertConfigured('saveCitizenReport');
  }

  saveMediaAttachment(
    _attachment: MediaAttachmentInput & {
      reportId: string;
      analysis?: MediaAnalysisResult | null;
      expiresAt?: string | null;
    },
  ): void {
    this.assertConfigured('saveMediaAttachment');
  }

  listExpiredMedia(
    _nowIso: string,
  ): Array<{ id: string; storageUri: string | null }> {
    this.assertConfigured('listExpiredMedia');
  }

  deleteExpiredMediaRecords(_nowIso: string): number {
    this.assertConfigured('deleteExpiredMediaRecords');
  }

  upsertIncident(
    _record: IncidentRecord,
    _canonicalKey: string | null,
    _hazardCategory: string,
  ): void {
    this.assertConfigured('upsertIncident');
  }

  mergeIncidentTransactional(
    _existing: IncidentRecord,
    _incoming: IncidentRecord,
    _canonicalKey: string | null,
    _hazardCategory: string,
  ): void {
    this.assertConfigured('mergeIncidentTransactional');
  }

  getIncidentById(_id: string): IncidentRecord | null {
    this.assertConfigured('getIncidentById');
  }

  listIncidents(): Array<{
    record: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
  }> {
    this.assertConfigured('listIncidents');
  }

  deleteAllIncidents(): void {
    this.assertConfigured('deleteAllIncidents');
  }

  saveVerificationMutation(_params: {
    incident: IncidentRecord;
    canonicalKey: string | null;
    hazardCategory: string;
    verificationRecord: VerificationRecord;
    auditLog: AuditLogEntry;
    links?: IncidentLink[];
  }): void {
    this.assertConfigured('saveVerificationMutation');
  }

  listVerificationRecords(_incidentId?: string): VerificationRecord[] {
    this.assertConfigured('listVerificationRecords');
  }

  listIncidentLinks(_incidentId?: string): IncidentLink[] {
    this.assertConfigured('listIncidentLinks');
  }

  upsertIncidentCluster(_cluster: IncidentCluster): void {
    this.assertConfigured('upsertIncidentCluster');
  }

  listIncidentClusters(): IncidentCluster[] {
    this.assertConfigured('listIncidentClusters');
  }

  saveResourceRecommendations(
    _incidentId: string,
    _recs: ResourceRecommendationRecord[],
  ): void {
    this.assertConfigured('saveResourceRecommendations');
  }

  listResourceRecommendations(
    _incidentId?: string,
  ): ResourceRecommendationRecord[] {
    this.assertConfigured('listResourceRecommendations');
  }

  appendAuditLog(_entry: AuditLogEntry): void {
    this.assertConfigured('appendAuditLog');
  }

  listAuditLogs(_limit?: number, _entityId?: string): AuditLogEntry[] {
    this.assertConfigured('listAuditLogs');
  }

  saveModelRun(_run: ModelRunRecord): void {
    this.assertConfigured('saveModelRun');
  }

  listModelRuns(_limit?: number): ModelRunRecord[] {
    this.assertConfigured('listModelRuns');
  }

  saveEvaluationResult(
    _report: TrustMetricsReport & {
      id: string;
      modelId?: string;
      promptVersion?: string;
    },
  ): void {
    this.assertConfigured('saveEvaluationResult');
  }

  listEvaluationResults(_limit?: number): EvaluationComparisonEntry[] {
    this.assertConfigured('listEvaluationResults');
  }

  getIdempotencyRecord(_key: string): IdempotencyRecord | null {
    this.assertConfigured('getIdempotencyRecord');
  }

  saveIdempotencyRecord(_record: IdempotencyRecord): void {
    this.assertConfigured('saveIdempotencyRecord');
  }

  enqueueOutboxEvent(_input: OutboxEnqueueInput): OutboxEvent {
    this.assertConfigured('enqueueOutboxEvent');
  }

  claimOutboxEvents(_limit: number, _nowIso?: string): OutboxEvent[] {
    this.assertConfigured('claimOutboxEvents');
  }

  ackOutboxEvent(_id: string): void {
    this.assertConfigured('ackOutboxEvent');
  }

  retryOrDlqOutboxEvent(
    _id: string,
    _errorReason: string,
    _nextAttemptAt: string,
  ): { movedToDlq: boolean; event: OutboxEvent | null } {
    this.assertConfigured('retryOrDlqOutboxEvent');
  }

  listOutboxEvents(
    _status?: OutboxEvent['status'],
    _limit?: number,
  ): OutboxEvent[] {
    this.assertConfigured('listOutboxEvents');
  }

  listDlqEvents(_limit?: number): DlqEvent[] {
    this.assertConfigured('listDlqEvents');
  }

  getQueueDepth(): QueueDepthSnapshot {
    this.assertConfigured('getQueueDepth');
  }

  purgeExpiredRecords(_params: {
    modelRunCutoffIso: string;
    nowIso: string;
    simulationCutoffIso: string;
  }): PurgeResult {
    this.assertConfigured('purgeExpiredRecords');
  }
}
