import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import {
  VerifyActionSchema,
  sanitizeUploadFilename,
} from '../shared/index.js';
import { seedDatabase } from '../server/db/seed.js';
import { SqliteRepository } from '../server/db/sqliteRepository.js';
import {
  assertProductionAuthConfig,
  requireBearerAuth,
  requireRole,
  resolveActor,
} from '../server/middleware/auth.js';
import {
  MAX_IMAGE_BYTES,
  UploadValidationError,
  inspectMp4Metadata,
  inspectWebmMetadata,
  resolveSafeUploadPath,
  validateAndStoreMediaAttachment,
  validateMagicBytes,
} from '../server/middleware/upload.js';
import {
  InProcessDurableBus,
  OUTBOX_TOPICS,
  QueueBackpressureError,
} from '../server/queue/durableBus.js';
import { KafkaEventBusAdapter } from '../server/queue/kafkaAdapter.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'crisissense-gate2-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('M1 Gate 2 Adversarial Regression Probes', () => {
  it('inspectWebmMetadata ignores truncated TimecodeScale/PixelWidth/PixelHeight elements instead of reading out-of-bounds NaN', () => {
    // Info element containing valid Duration (5000ms -> 5s with default 1_000_000ns scale)
    // followed by a truncated TimecodeScale (0x2ad7b1) declaring 4 bytes with only 1 byte present.
    const truncatedScaleWebm = Buffer.from([
      0x18, 0x53, 0x80, 0x67, 0x93, // Segment (size 19)
      0x15, 0x49, 0xa9, 0x66, 0x8e, // Info (size 14)
      0x44, 0x89, 0x84, 0x45, 0x9c, 0x40, 0x00, // Duration = 5000.0 (floatBE)
      0x2a, 0xd7, 0xb1, 0x84, 0x0f, // TimecodeScale declares 4 bytes, truncated after 1 byte
    ]);
    const meta = inspectWebmMetadata(truncatedScaleWebm);
    expect(meta.durationSec).toBe(5);

    // Truncated PixelWidth (0xb0) must not produce NaN or bogus width
    const truncatedWidthWebm = Buffer.from([
      0x18, 0x53, 0x80, 0x67, 0x8f, // Segment
      0x16, 0x54, 0xae, 0x6b, 0x8a, // Tracks
      0xae, 0x88, // TrackEntry
      0xe0, 0x86, // Video
      0xb0, 0x84, 0x07, // PixelWidth declares 4 bytes, truncated after 1 byte
    ]);
    const wMeta = inspectWebmMetadata(truncatedWidthWebm);
    expect(wMeta.width).toBeUndefined();
  });

  it('enforces upload magic bytes, decoded base64 size limits, path traversal via filename and id, and MP4 v1 64-bit boxes', () => {
    const uploadDir = makeTempDir();
    const pngBytes = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00,
    ]);
    const wavBytes = Buffer.from('RIFF\x00\x00\x00\x00WAVE', 'latin1');
    const webpBytes = Buffer.from('RIFF\x00\x00\x00\x00WEBP', 'latin1');

    expect(validateMagicBytes(pngBytes, 'image/jpeg')).toBe(false);
    expect(validateMagicBytes(wavBytes, 'image/webp')).toBe(false);
    expect(validateMagicBytes(webpBytes, 'audio/wav')).toBe(false);

    // Spoofed small sizeBytes with oversized decoded base64 payload must still 413
    const oversizedBuf = Buffer.concat([
      pngBytes,
      Buffer.alloc(MAX_IMAGE_BYTES + 16),
    ]);
    expect(() =>
      validateAndStoreMediaAttachment(
        {
          modality: 'image',
          filename: 'bomb.png',
          mimeType: 'image/png',
          sizeBytes: 64,
          base64Data: oversizedBuf.toString('base64'),
        },
        { uploadDir },
      ),
    ).toThrow(UploadValidationError);

    // Path traversal via filename or attachment.id must be neutralized/blocked
    expect(sanitizeUploadFilename('../../etc/passwd/')).toBe('upload.bin');
    expect(() =>
      resolveSafeUploadPath(uploadDir, 'ok.png', '../../outside'),
    ).toThrow(UploadValidationError);

    // MP4 64-bit boxSize=1 + mvhd v1
    const mvhdV1 = Buffer.alloc(120);
    mvhdV1.writeUInt32BE(120, 0);
    mvhdV1.write('mvhd', 4, 'ascii');
    mvhdV1[8] = 1;
    mvhdV1.writeUInt32BE(1000, 8 + 20);
    mvhdV1.writeUInt32BE(0, 8 + 24);
    mvhdV1.writeUInt32BE(25_500, 8 + 28);
    const moovHeader = Buffer.alloc(16);
    moovHeader.writeUInt32BE(1, 0);
    moovHeader.write('moov', 4, 'ascii');
    moovHeader.writeUInt32BE(0, 8);
    moovHeader.writeUInt32BE(16 + mvhdV1.length, 12);
    expect(
      inspectMp4Metadata(Buffer.concat([moovHeader, mvhdV1])).durationSec,
    ).toBe(25.5);
  });

  it('enforces SqliteRepository FK integrity, partial corrupt spill tolerance, and InProcessDurableBus backpressure + DLQ', async () => {
    const dir = makeTempDir();
    const spillPath = path.join(dir, 'spill.jsonl');
    const repo = new SqliteRepository({
      dbPath: path.join(dir, 'db.sqlite'),
      spillPath,
    });
    try {
      expect(() =>
        repo.upsertUser({
          id: 'u-fk',
          username: 'u-fk',
          displayName: 'FK Test',
          role: 'operator',
          tokenHash: 'abc',
        }),
      ).toThrow(/FOREIGN KEY/i);

      expect(() =>
        repo.saveMediaAttachment({
          id: 'med-fk',
          reportId: 'missing-report',
          modality: 'image',
          filename: 'x.png',
          mimeType: 'image/png',
          sizeBytes: 10,
        }),
      ).toThrow(/FOREIGN KEY/i);

      const now = new Date().toISOString();
      fs.writeFileSync(
        spillPath,
        `${JSON.stringify({
          opId: 'audit:valid',
          kind: 'audit_log',
          createdAt: now,
          payload: {
            id: 'aud-valid',
            actorId: 'op-1',
            actorRole: 'operator',
            action: 'test',
            entityType: 'system',
            entityId: 'sys-1',
            details: {},
            requestId: null,
            createdAt: now,
          },
        })}\n{CORRUPT_LINE\n`,
        'utf8',
      );
      const partial = await repo.replaySpill();
      expect(partial).toEqual({ replayed: 1, remaining: 1 });
      expect(repo.getDbStatus()).toBe('degraded');
      fs.rmSync(spillPath, { force: true });

      const bus = new InProcessDurableBus(repo, {
        maxQueueDepth: 2,
        maxAttempts: 2,
        baseRetryDelayMs: 0,
        kafkaAdapter: new KafkaEventBusAdapter({
          brokers: ['127.0.0.1:59997'],
          connectTimeoutMs: 50,
        }),
      });
      bus.registerConsumer(OUTBOX_TOPICS.SPEECH_TRANSCRIPTION, async () => {
        throw new Error('ASR down');
      });
      bus.registerConsumer(OUTBOX_TOPICS.TEXT_TRIAGE, async () => {});
      bus.enqueue({
        topic: OUTBOX_TOPICS.SPEECH_TRANSCRIPTION,
        eventType: 'speech.run',
        payload: {},
      });
      bus.enqueue({
        topic: OUTBOX_TOPICS.TEXT_TRIAGE,
        eventType: 'text.run',
        payload: {},
      });
      expect(() =>
        bus.enqueue({
          topic: OUTBOX_TOPICS.TEXT_TRIAGE,
          eventType: 'overflow',
          payload: {},
        }),
      ).toThrow(QueueBackpressureError);

      await bus.drainOnce();
      await bus.drainOnce(new Date(Date.now() + 5000).toISOString());
      const dlq = repo.listDlqEvents();
      expect(dlq).toHaveLength(1);
      expect(dlq[0]?.topic).toBe(OUTBOX_TOPICS.SPEECH_TRANSCRIPTION);
    } finally {
      repo.close();
    }
  });

  it('prevents RBAC escalation, protects requireRole routes under API_PUBLIC_READ, and validates VerifyActionSchema link invariants', async () => {
    const prevEnv = { ...process.env };
    try {
      expect(() =>
        assertProductionAuthConfig({
          NODE_ENV: 'Production ',
          API_BEARER_TOKEN: `   ${'a'.repeat(29)}`,
        }),
      ).toThrow(/at least 32/);

      process.env.API_BEARER_TOKEN = 'legacy-super-secret-token-32-chars!!';
      process.env.AUTH_USERS_JSON = JSON.stringify([
        { id: 'ing-1', role: 'ingest_gateway', token: 'ing-tok' },
        { id: 'bad-1', role: 'superadmin', token: 'bad-tok' },
      ]);
      process.env.API_PUBLIC_READ = '1';

      const app = express();
      app.use(express.json());
      app.use('/api', requireBearerAuth());
      app.get('/api/incidents', (_req, res) => res.json({ ok: true }));
      app.get('/api/admin-only', requireRole('admin'), (_req, res) =>
        res.json({ ok: true }),
      );
      app.patch(
        '/api/incidents/1/verify',
        requireRole('operator', 'supervisor', 'admin'),
        (_req, res) => res.json({ ok: true }),
      );

      expect((await request(app).get('/api/incidents')).status).toBe(200);
      expect((await request(app).get('/api/admin-only')).status).toBe(401);
      expect(
        (
          await request(app)
            .patch('/api/incidents/1/verify')
            .set('Authorization', 'Bearer bad-tok')
            .send({})
        ).status,
      ).toBe(401);
      expect(
        (
          await request(app)
            .patch('/api/incidents/1/verify')
            .set('Authorization', 'Bearer ing-tok')
            .set('X-Role', 'admin')
            .send({ role: 'admin' })
        ).status,
      ).toBe(403);

      const authRepo = new SqliteRepository({
        dbPath: ':memory:',
        spillPath: path.join(makeTempDir(), 'auth-spill.jsonl'),
      });
      seedDatabase(authRepo, { nodeEnv: 'development' });
      authRepo.upsertUser({
        id: 'inactive-1',
        username: 'inactive-1',
        displayName: 'Inactive',
        role: 'admin',
        tokenHash: crypto.createHash('sha256').update('inactive-tok').digest('hex'),
        active: false,
      });
      expect(
        resolveActor(
          {
            headers: { authorization: 'Bearer inactive-tok' },
          } as unknown as express.Request,
          authRepo,
        ),
      ).toBeNull();
      authRepo.close();

      expect(VerifyActionSchema.safeParse({ action: 'link' }).success).toBe(
        false,
      );
      expect(
        VerifyActionSchema.safeParse({
          action: 'link',
          linkedIncidentIds: [],
        }).success,
      ).toBe(false);
      expect(
        VerifyActionSchema.safeParse({
          action: 'link',
          linkedIncidentIds: ['inc-2'],
        }).success,
      ).toBe(true);
    } finally {
      process.env = prevEnv;
    }
  });
});
