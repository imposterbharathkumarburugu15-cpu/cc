import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  VerifyActionSchema,
  type IncidentRecord,
  type ModelRunRecord,
} from '../shared/index.js';
import { PostgresRepository } from '../server/db/postgresRepository.js';
import { runRetentionPurge } from '../server/db/retention.js';
import { seedDatabase } from '../server/db/seed.js';
import { SqliteRepository } from '../server/db/sqliteRepository.js';
import {
  InProcessDurableBus,
  OUTBOX_TOPICS,
  QueueBackpressureError,
} from '../server/queue/durableBus.js';
import { KafkaEventBusAdapter } from '../server/queue/kafkaAdapter.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'crisissense-db-test-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeIncident(overrides: Partial<IncidentRecord> = {}): IncidentRecord {
  const now = new Date().toISOString();
  const id = overrides.id ?? `inc-${crypto.randomUUID()}`;
  return {
    id,
    createdAt: now,
    updatedAt: now,
    maskedText: 'Water rising rapidly at Gosaba jetty, 6 people trapped.',
    piiMetadata: { hasPII: false, redactedCount: 0, types: [] },
    securityFlags: {
      promptInjectionDetected: false,
      injectionPatterns: [],
      prankSuspected: false,
      spamSuspected: false,
      xssSanitized: false,
      reasons: [],
    },
    extracted: {
      language: 'en',
      location: 'Gosaba',
      locationVerified: true,
      coordinates: { lat: 22.1652, lng: 88.8079 },
      peopleCount: 6,
      injuries: null,
      resourcesNeeded: ['rescue boat'],
      urgency: 'Critical',
      confidence: 0.9,
      reason: '6 people trapped in rising floodwater at Gosaba.',
      hazardType: 'flooding',
      injuryStatus: 'unknown',
      confidenceSource: 'deterministic_rule',
    },
    priorityScore: 88,
    needsVerification: false,
    verificationReasons: [],
    verificationStatus: 'pending',
    operatorNotes: null,
    clusterId: 'cluster-gosaba-flood',
    mergedCount: 1,
    mergedSources: [
      {
        reportId: `rep-${id}`,
        maskedText: 'Water rising rapidly at Gosaba jetty, 6 people trapped.',
        receivedAt: now,
        language: 'en',
      },
    ],
    suggestedPlan: {
      advisoryNotice: 'Operator approval required.',
      suggestions: [
        {
          priority: 1,
          teamType: 'NDRF / Riverine Boat Rescue',
          resources: ['rescue boat'],
          rationale: '6 people trapped in floodwater',
          requiresOperatorApproval: true,
        },
      ],
    },
    pipelineTrace: [
      {
        agent: 'Extractor',
        step: 1,
        promptVersion: 'v1.2.0',
        mode: 'deterministic',
        durationMs: 2,
        summary: 'Extracted Gosaba flood report',
        warnings: [],
      },
    ],
    audit: {
      passed: true,
      hallucinationDetected: false,
      hallucinatedFields: [],
      correctionsApplied: [],
      auditNotes: 'Grounded',
    },
    pipelineMode: 'fallback',
    reportId: `rep-${id}`,
    ...overrides,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Relational Persistence (SqliteRepository + Postgres DDL + Seed + Retention)', () => {
  it('initializes all 21 tables and seeds Bengal roles, demo users, locations, and resource inventory', () => {
    const dir = makeTempDir();
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'test.db'),
      spillPath: path.join(dir, 'spill.jsonl'),
    });
    try {
      const tables = repo.listTableNames();
      for (const expected of [
        'roles',
        'users',
        'locations',
        'citizen_reports',
        'media_attachments',
        'extracted_entities',
        'incidents',
        'incident_reports',
        'incident_events',
        'verification_records',
        'incident_links',
        'incident_clusters',
        'resource_inventory',
        'resource_recommendations',
        'operator_actions',
        'audit_logs',
        'model_runs',
        'evaluation_results',
        'outbox_events',
        'dlq_events',
        'idempotency_keys',
      ]) {
        expect(tables).toContain(expected);
      }

      const seeded = seedDatabase(repo, { nodeEnv: 'development' });
      expect(seeded.rolesSeeded).toBe(5);
      expect(seeded.usersSeeded).toBe(4);
      expect(seeded.locationsSeeded).toBeGreaterThanOrEqual(32);
      expect(seeded.resourcesSeeded).toBeGreaterThanOrEqual(10);

      expect(repo.listLocations().length).toBeGreaterThanOrEqual(32);
      const inventory = repo.listResourceInventory();
      expect(inventory.some((r) => r.category === 'rescue_boat')).toBe(true);
      expect(inventory.some((r) => r.baseLocation === 'Gosaba')).toBe(true);

      // Production seeding must skip demo users unless explicitly requested
      const prodRepo = new SqliteRepository({
        dbPath: ':memory:',
        spillPath: path.join(dir, 'prod-spill.jsonl'),
      });
      const prodSeed = seedDatabase(prodRepo, { nodeEnv: 'production' });
      expect(prodSeed.usersSeeded).toBe(0);
      prodRepo.close();
    } finally {
      repo.close();
    }
  });

  it('reports PostgresRepository as unconfigured unless DATABASE_URL and driver are wired, and ships PostGIS+pgvector DDL', () => {
    const pgUnconfigured = new PostgresRepository({ connectionString: '' });
    expect(pgUnconfigured.configured).toBe(false);
    expect(pgUnconfigured.getDbStatus()).toBe('unavailable');
    expect(() => pgUnconfigured.listIncidents()).toThrow(/DATABASE_URL/i);

    const pgUrlOnly = new PostgresRepository({
      connectionString: 'postgres://user:pass@localhost:5432/crisissense',
      driverConnected: false,
    });
    expect(pgUrlOnly.configured).toBe(false);
    expect(() => pgUrlOnly.listIncidents()).toThrow(/driver is not wired/i);

    const sqlPath = path.resolve(
      process.cwd(),
      'server/db/migrations/postgres_001_init.sql',
    );
    const sql = fs.readFileSync(sqlPath, 'utf8');
    expect(sql).toContain('CREATE EXTENSION IF NOT EXISTS postgis');
    expect(sql).toContain('CREATE EXTENSION IF NOT EXISTS vector');
    expect(sql).toContain('GEOGRAPHY(POINT, 4326)');
    expect(sql).toContain('vector(384)');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS outbox_events');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS dlq_events');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS idempotency_keys');
  });

  it('persists reports, merges, verification mutations, links, clusters, model runs, and idempotency keys', () => {
    const dir = makeTempDir();
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'ops.db'),
      spillPath: path.join(dir, 'spill.jsonl'),
    });
    try {
      const inc1 = makeIncident({ id: 'inc-1', reportId: 'rep-1' });
      const inc2 = makeIncident({
        id: 'inc-2',
        reportId: 'rep-2',
        extracted: {
          ...makeIncident().extracted,
          location: null,
          locationVerified: false,
          coordinates: null,
        },
        needsVerification: true,
        verificationStatus: 'needs_verification',
      });

      repo.saveCitizenReport({
        id: 'rep-1',
        maskedText: inc1.maskedText,
        source: 'manual',
        language: 'en',
        piiMetadata: inc1.piiMetadata,
        securityFlags: inc1.securityFlags,
        createdAt: inc1.createdAt,
      });
      repo.saveCitizenReport({
        id: 'rep-2',
        maskedText: inc2.maskedText,
        source: 'manual',
        language: 'en',
        piiMetadata: inc2.piiMetadata,
        securityFlags: inc2.securityFlags,
        createdAt: inc2.createdAt,
      });

      repo.upsertIncident(inc1, 'gosaba', 'flooding');
      repo.upsertIncident(inc2, null, 'flooding');

      const merged: IncidentRecord = {
        ...inc1,
        mergedCount: 2,
        updatedAt: new Date().toISOString(),
      };
      repo.mergeIncidentTransactional(merged, inc2, 'gosaba', 'flooding');
      expect(repo.getIncidentById('inc-1')?.mergedCount).toBe(2);

      // Verify link action schema refinement
      expect(
        VerifyActionSchema.safeParse({ action: 'link' }).success,
      ).toBe(false);
      expect(
        VerifyActionSchema.safeParse({
          action: 'link',
          targetIncidentId: 'inc-2',
        }).success,
      ).toBe(true);

      const now = new Date().toISOString();
      repo.saveVerificationMutation({
        incident: {
          ...inc2,
          verificationStatus: 'escalated',
          escalationReason: 'Unclear location needs field patrol verification',
          linkedIncidentIds: ['inc-1'],
        },
        canonicalKey: null,
        hazardCategory: 'flooding',
        verificationRecord: {
          id: 'vr-1',
          incidentId: 'inc-2',
          actorId: 'sup-1',
          actorRole: 'supervisor',
          action: 'escalate',
          previousStatus: 'needs_verification',
          nextStatus: 'escalated',
          operatorNotes: 'Escalating to district officer',
          edits: null,
          linkedIncidentIds: ['inc-1'],
          escalationReason: 'Unclear location needs field patrol verification',
          createdAt: now,
        },
        auditLog: {
          id: 'audit-1',
          actorId: 'sup-1',
          actorRole: 'supervisor',
          action: 'incident_escalate',
          entityType: 'incident',
          entityId: 'inc-2',
          details: { targetIncidentId: 'inc-1' },
          requestId: 'req-123',
          createdAt: now,
        },
        links: [
          {
            id: 'link-1',
            sourceIncidentId: 'inc-2',
            targetIncidentId: 'inc-1',
            linkType: 'operator_link',
            createdBy: 'sup-1',
            notes: 'Related surge report',
            createdAt: now,
          },
        ],
      });

      expect(repo.getIncidentById('inc-2')?.verificationStatus).toBe(
        'escalated',
      );
      expect(repo.listVerificationRecords('inc-2')).toHaveLength(1);
      expect(repo.listIncidentLinks('inc-2')).toHaveLength(1);
      expect(repo.listAuditLogs(10, 'inc-2')).toHaveLength(1);

      const run: ModelRunRecord = {
        id: 'mr-1',
        reportId: 'rep-1',
        stage: 'Extractor',
        provider: 'gemini',
        modelId: 'gemini-2.5-flash',
        promptVersion: 'v1.2.0',
        modality: 'text',
        status: 'success',
        latencyMs: 310,
        inputTokens: 120,
        outputTokens: 64,
        estimatedCostUsd: 0.00012,
        errorReason: null,
        createdAt: now,
      };
      repo.saveModelRun(run);
      expect(repo.listModelRuns(10)[0]?.modelId).toBe('gemini-2.5-flash');

      repo.saveIdempotencyRecord({
        key: 'idem-1',
        route: 'POST /api/triage',
        requestHash: 'abc123',
        statusCode: 200,
        responseJson: JSON.stringify({ ok: true }),
        createdAt: now,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      });
      expect(repo.getIdempotencyRecord('idem-1')?.requestHash).toBe('abc123');
    } finally {
      repo.close();
    }
  });

  it('spills writes to recovery-events.jsonl when DB is unavailable and replays idempotently upon recovery', async () => {
    const dir = makeTempDir();
    const spillPath = path.join(dir, 'recovery-events.jsonl');
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'failover.db'),
      spillPath,
    });
    try {
      repo.setSimulatedUnavailable(true);
      expect(repo.getDbStatus()).toBe('unavailable');

      const inc = makeIncident({ id: 'inc-spill-1', reportId: 'rep-spill-1' });
      repo.saveCitizenReport({
        id: 'rep-spill-1',
        maskedText: inc.maskedText,
        source: 'manual',
        language: 'en',
        piiMetadata: inc.piiMetadata,
        securityFlags: inc.securityFlags,
        createdAt: inc.createdAt,
      });
      repo.upsertIncident(inc, 'gosaba', 'flooding');
      repo.enqueueOutboxEvent({
        topic: OUTBOX_TOPICS.TEXT_TRIAGE,
        eventType: 'incident.created',
        payload: { incidentId: inc.id },
      });

      expect(repo.getSpillPendingCount()).toBe(3);
      expect(fs.existsSync(spillPath)).toBe(true);

      // Restore DB and replay
      repo.setSimulatedUnavailable(false);
      expect(repo.getDbStatus()).toBe('degraded');

      const replayResult = await repo.replaySpill();
      expect(replayResult.replayed).toBe(3);
      expect(replayResult.remaining).toBe(0);
      expect(repo.getSpillPendingCount()).toBe(0);
      expect(repo.getDbStatus()).toBe('healthy');
      expect(repo.getIncidentById('inc-spill-1')?.id).toBe('inc-spill-1');
      expect(repo.listOutboxEvents('pending', 10)).toHaveLength(1);
    } finally {
      repo.close();
    }
  });

  it('purges expired media files, model_runs, idempotency_keys, and old simulated incidents while logging to audit_logs', () => {
    const dir = makeTempDir();
    const uploadDir = path.join(dir, 'uploads');
    fs.mkdirSync(uploadDir, { recursive: true });
    const expiredFile = path.join(uploadDir, 'old-photo.png');
    fs.writeFileSync(expiredFile, Buffer.from([0x89, 0x50, 0x4e, 0x47]));

    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'retention.db'),
      spillPath: path.join(dir, 'spill.jsonl'),
    });
    try {
      const oldIso = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();
      const expiredIso = new Date(Date.now() - 60_000).toISOString();
      const nowIso = new Date().toISOString();

      repo.saveCitizenReport({
        id: 'rep-ret-1',
        maskedText: 'Flooding at Canning',
        source: 'simulate',
        language: 'en',
        piiMetadata: { hasPII: false, redactedCount: 0, types: [] },
        securityFlags: {
          promptInjectionDetected: false,
          injectionPatterns: [],
          prankSuspected: false,
          spamSuspected: false,
          xssSanitized: false,
          reasons: [],
        },
        dataOrigin: 'simulated',
        createdAt: oldIso,
      });

      repo.saveMediaAttachment({
        id: 'med-1',
        reportId: 'rep-ret-1',
        modality: 'image',
        filename: 'old-photo.png',
        mimeType: 'image/png',
        sizeBytes: 4,
        storageUri: expiredFile,
        expiresAt: expiredIso,
      });

      repo.upsertIncident(
        makeIncident({
          id: 'inc-sim-old',
          reportId: 'rep-ret-1',
          dataOrigin: 'simulated',
          createdAt: oldIso,
        }),
        'canning',
        'flooding',
      );

      repo.saveModelRun({
        id: 'mr-old',
        reportId: 'rep-ret-1',
        stage: 'Extractor',
        provider: 'deterministic',
        modelId: 'deterministic-v1',
        promptVersion: 'v1.2.0',
        modality: 'text',
        status: 'success',
        latencyMs: 5,
        inputTokens: null,
        outputTokens: null,
        estimatedCostUsd: 0,
        errorReason: null,
        createdAt: oldIso,
      });

      repo.saveIdempotencyRecord({
        key: 'old-idem',
        route: 'POST /api/triage',
        requestHash: 'hash1',
        statusCode: 200,
        responseJson: '{}',
        createdAt: oldIso,
        expiresAt: expiredIso,
      });

      const summary = runRetentionPurge(repo, {
        uploadDir,
        retentionDays: 30,
        mediaRetentionHours: 72,
      });

      expect(summary.filesRemoved).toBeGreaterThanOrEqual(1);
      expect(fs.existsSync(expiredFile)).toBe(false);
      expect(summary.expiredMediaDeleted).toBe(1);
      expect(summary.modelRunsDeleted).toBe(1);
      expect(summary.idempotencyDeleted).toBe(1);
      expect(summary.simulatedIncidentsDeleted).toBe(1);
      expect(nowIso.length).toBeGreaterThan(0);

      const audits = repo.listAuditLogs(10, 'retention-policy');
      expect(audits[0]?.action).toBe('retention_purge');
    } finally {
      repo.close();
    }
  });
});

describe('Durable Outbox, Retry/DLQ, Backpressure & Kafka Fallback', () => {
  it('enqueues, dispatches multimodal consumers, retries failures with backoff, and moves exhausted events to DLQ', async () => {
    const dir = makeTempDir();
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'queue.db'),
      spillPath: path.join(dir, 'spill.jsonl'),
    });
    try {
      const bus = new InProcessDurableBus(repo, {
        maxQueueDepth: 5,
        maxAttempts: 2,
        baseRetryDelayMs: 0,
        workerConcurrency: 4,
      });

      const handled: string[] = [];
      bus.registerMultimodalWorkers({
        TextWorker: async (ev) => {
          handled.push(ev.id);
        },
        VisionWorker: async () => {
          throw new Error('Vision model timeout');
        },
      });

      const { event: textEv } = bus.enqueue({
        topic: OUTBOX_TOPICS.TEXT_TRIAGE,
        eventType: 'triage.requested',
        payload: { text: 'Flood at Kakdwip' },
      });
      const { event: visionEv } = bus.enqueue({
        topic: OUTBOX_TOPICS.VISION_ANALYSIS,
        eventType: 'vision.requested',
        payload: { filename: 'flood.jpg' },
      });

      // Attempt 1
      const pass1 = await bus.drainOnce();
      expect(pass1.acked).toBe(1);
      expect(pass1.retried).toBe(1);
      expect(handled).toEqual([textEv.id]);

      // Attempt 2 -> exhausted -> DLQ
      const pass2 = await bus.drainOnce(
        new Date(Date.now() + 1000).toISOString(),
      );
      expect(pass2.dlqMoved).toBe(1);

      const dlq = repo.listDlqEvents();
      expect(dlq).toHaveLength(1);
      expect(dlq[0]?.outboxEventId).toBe(visionEv.id);
      expect(dlq[0]?.errorReason).toContain('Vision model timeout');

      // Backpressure check when active queue reaches MAX_QUEUE_DEPTH
      for (let i = 0; i < 5; i += 1) {
        bus.enqueue({
          topic: OUTBOX_TOPICS.RAG_INDEX,
          eventType: 'rag.upsert',
          payload: { seq: i },
        });
      }
      expect(() =>
        bus.enqueue({
          topic: OUTBOX_TOPICS.RAG_INDEX,
          eventType: 'rag.upsert',
          payload: { overflow: true },
        }),
      ).toThrow(QueueBackpressureError);
    } finally {
      repo.close();
    }
  });

  it('activates Kafka adapter only when KAFKA_BROKERS is set and falls back cleanly to SQLite outbox on failure', async () => {
    const dir = makeTempDir();
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'kafka.db'),
      spillPath: path.join(dir, 'spill.jsonl'),
    });
    try {
      const unconfiguredKafka = new KafkaEventBusAdapter({ brokers: [] });
      expect(unconfiguredKafka.configured).toBe(false);
      expect(unconfiguredKafka.isAvailable()).toBe(false);

      const failingKafka = new KafkaEventBusAdapter({
        brokers: ['127.0.0.1:9092'],
        client: {
          publish: async () => {
            throw new Error('Broker leader not available');
          },
        },
      });
      expect(failingKafka.configured).toBe(true);

      const bus = new InProcessDurableBus(repo, {
        kafkaAdapter: failingKafka,
        maxAttempts: 3,
        baseRetryDelayMs: 0,
      });
      const { event } = bus.enqueue({
        topic: OUTBOX_TOPICS.INCIDENT_EVENTS,
        eventType: 'incident.created',
        payload: { id: 'inc-kafka-1' },
      });

      const res = await bus.drainOnce();
      expect(res.retried).toBe(1);
      expect(failingKafka.getStatus().lastError).toContain(
        'Broker leader not available',
      );
      // Event remains durably in SQLite outbox (not dropped)
      const pending = repo.listOutboxEvents('failed');
      expect(pending.some((e) => e.id === event.id)).toBe(true);

      // Now inject healthy Kafka client
      const published: string[] = [];
      const healthyKafka = new KafkaEventBusAdapter({
        brokers: ['127.0.0.1:9092'],
        client: {
          publish: async (_topic, ev) => {
            published.push(ev.id);
          },
        },
      });
      const healthyBus = new InProcessDurableBus(repo, {
        kafkaAdapter: healthyKafka,
        baseRetryDelayMs: 0,
      });
      const pass2 = await healthyBus.drainOnce(
        new Date(Date.now() + 1000).toISOString(),
      );
      expect(pass2.acked).toBe(1);
      expect(published).toEqual([event.id]);
    } finally {
      repo.close();
    }
  });
});
