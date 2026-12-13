import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { seedDatabase } from '../server/db/seed.js';
import { SqliteRepository } from '../server/db/sqliteRepository.js';
import {
  MIN_PRODUCTION_TOKEN_LENGTH,
  assertProductionAuthConfig,
  hasValidBearer,
  requireBearerAuth,
  requireRole,
  resolveActor,
} from '../server/middleware/auth.js';
import {
  MAX_IMAGE_BYTES,
  UploadValidationError,
  inspectVideoContainerMetadata,
  validateAndStoreMediaAttachment,
  validateMagicBytes,
  validateMediaUploadMiddleware,
} from '../server/middleware/upload.js';

const ORIGINAL_TOKEN = process.env.API_BEARER_TOKEN;
const ORIGINAL_PUBLIC_READ = process.env.API_PUBLIC_READ;
const ORIGINAL_AUTH_USERS = process.env.AUTH_USERS_JSON;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crisissense-auth-test-'));
  tempDirs.push(dir);
  return dir;
}

function buildSyntheticMp4(
  durationSec: number,
  width: number,
  height: number,
): Buffer {
  const ftyp = Buffer.from([
    0x00, 0x00, 0x00, 0x14, // size 20
    0x66, 0x74, 0x79, 0x70, // 'ftyp'
    0x69, 0x73, 0x6f, 0x6d, // 'isom'
    0x00, 0x00, 0x02, 0x00,
    0x69, 0x73, 0x6f, 0x6d,
  ]);

  // mvhd: 8-byte header + 100-byte v0 body = 108 bytes
  const mvhd = Buffer.alloc(108);
  mvhd.writeUInt32BE(108, 0);
  mvhd.write('mvhd', 4, 'ascii');
  mvhd.writeUInt32BE(1000, 8 + 12); // timescale = 1000
  mvhd.writeUInt32BE(Math.round(durationSec * 1000), 8 + 16);

  // tkhd: 8-byte header + 84-byte v0 body = 92 bytes
  const tkhd = Buffer.alloc(92);
  tkhd.writeUInt32BE(92, 0);
  tkhd.write('tkhd', 4, 'ascii');
  tkhd.writeUInt16BE(width, 8 + 76);
  tkhd.writeUInt16BE(height, 8 + 80);

  const trak = Buffer.alloc(8 + tkhd.length);
  trak.writeUInt32BE(trak.length, 0);
  trak.write('trak', 4, 'ascii');
  tkhd.copy(trak, 8);

  const moov = Buffer.alloc(8 + mvhd.length + trak.length);
  moov.writeUInt32BE(moov.length, 0);
  moov.write('moov', 4, 'ascii');
  mvhd.copy(moov, 8);
  trak.copy(moov, 8 + mvhd.length);

  return Buffer.concat([ftyp, moov]);
}

function ebmlVintSize(len: number): Buffer {
  return Buffer.from([0x80 | len]);
}

function buildSyntheticWebm(
  durationSec: number,
  width: number,
  height: number,
): Buffer {
  const ebmlHeader = Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x84, 0x42, 0x86, 0x81, 0x01]);

  const timecodeScale = Buffer.from([0x2a, 0xd7, 0xb1, 0x84, 0x00, 0x0f, 0x42, 0x40]); // 1_000_000 ns
  const durationEl = Buffer.alloc(7);
  durationEl[0] = 0x44;
  durationEl[1] = 0x89;
  durationEl[2] = 0x84; // size 4 float
  durationEl.writeFloatBE(durationSec * 1000, 3);

  const infoBody = Buffer.concat([timecodeScale, durationEl]);
  const infoEl = Buffer.concat([
    Buffer.from([0x15, 0x49, 0xa9, 0x66]),
    ebmlVintSize(infoBody.length),
    infoBody,
  ]);

  const widthEl = Buffer.alloc(4);
  widthEl[0] = 0xb0;
  widthEl[1] = 0x82;
  widthEl.writeUInt16BE(width, 2);

  const heightEl = Buffer.alloc(4);
  heightEl[0] = 0xba;
  heightEl[1] = 0x82;
  heightEl.writeUInt16BE(height, 2);

  const videoBody = Buffer.concat([widthEl, heightEl]);
  const videoEl = Buffer.concat([
    Buffer.from([0xe0]),
    ebmlVintSize(videoBody.length),
    videoBody,
  ]);
  const trackEntry = Buffer.concat([
    Buffer.from([0xae]),
    ebmlVintSize(videoEl.length),
    videoEl,
  ]);
  const tracksEl = Buffer.concat([
    Buffer.from([0x16, 0x54, 0xae, 0x6b]),
    ebmlVintSize(trackEntry.length),
    trackEntry,
  ]);

  const segmentBody = Buffer.concat([infoEl, tracksEl]);
  const segmentEl = Buffer.concat([
    Buffer.from([0x18, 0x53, 0x80, 0x67]),
    ebmlVintSize(segmentBody.length),
    segmentBody,
  ]);

  return Buffer.concat([ebmlHeader, segmentEl]);
}

afterEach(() => {
  if (ORIGINAL_TOKEN === undefined) delete process.env.API_BEARER_TOKEN;
  else process.env.API_BEARER_TOKEN = ORIGINAL_TOKEN;

  if (ORIGINAL_PUBLIC_READ === undefined) delete process.env.API_PUBLIC_READ;
  else process.env.API_PUBLIC_READ = ORIGINAL_PUBLIC_READ;

  if (ORIGINAL_AUTH_USERS === undefined) delete process.env.AUTH_USERS_JSON;
  else process.env.AUTH_USERS_JSON = ORIGINAL_AUTH_USERS;

  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Auth & RBAC Middleware', () => {
  it('enforces MIN_PRODUCTION_TOKEN_LENGTH in production and allows dev mode', () => {
    expect(() =>
      assertProductionAuthConfig({ NODE_ENV: 'production' }),
    ).toThrow(/required in production/);
    expect(() =>
      assertProductionAuthConfig({
        NODE_ENV: 'prod',
        API_BEARER_TOKEN: 'short',
      }),
    ).toThrow(/at least 32/);
    expect(() =>
      assertProductionAuthConfig({
        NODE_ENV: 'production',
        API_BEARER_TOKEN: 'a'.repeat(MIN_PRODUCTION_TOKEN_LENGTH),
      }),
    ).not.toThrow();
  });

  it('resolves legacy bearer, AUTH_USERS_JSON roles, and DB user tokens and enforces requireRole', async () => {
    process.env.API_BEARER_TOKEN = 'legacy-supervisor-secret-token-1234';
    process.env.AUTH_USERS_JSON = JSON.stringify([
      {
        id: 'op-1',
        role: 'operator',
        displayName: 'Desk Operator 1',
        token: 'op-token-123',
      },
      {
        id: 'adm-1',
        role: 'admin',
        displayName: 'Control Admin',
        token: 'adm-token-123',
      },
      {
        id: 'ana-1',
        role: 'analyst',
        displayName: 'Eval Analyst',
        token: 'ana-token-123',
      },
    ]);

    const app = express();
    app.use(express.json());
    app.use('/api', requireBearerAuth());
    app.get('/api/health', (_req, res) => res.json({ ok: true }));
    app.get('/api/incidents', (req, res) => res.json({ actor: req.actor }));
    app.patch(
      '/api/incidents/1/verify',
      requireRole('operator', 'supervisor', 'admin'),
      (req, res) => res.json({ actor: req.actor }),
    );
    app.delete(
      '/api/incidents',
      requireRole('supervisor', 'admin'),
      (req, res) => res.json({ actor: req.actor }),
    );

    // Health stays open without token
    expect((await request(app).get('/api/health')).status).toBe(200);

    // Missing or wrong token -> 401
    expect((await request(app).get('/api/incidents')).status).toBe(401);
    expect(
      (
        await request(app)
          .get('/api/incidents')
          .set('Authorization', 'Bearer wrong')
      ).status,
    ).toBe(401);

    // Operator can verify, cannot delete (403)
    const opVerify = await request(app)
      .patch('/api/incidents/1/verify')
      .set('Authorization', 'Bearer op-token-123')
      .send({});
    expect(opVerify.status).toBe(200);
    expect(opVerify.body.actor.role).toBe('operator');

    const opDelete = await request(app)
      .delete('/api/incidents')
      .set('Authorization', 'Bearer op-token-123');
    expect(opDelete.status).toBe(403);
    expect(opDelete.body.actorRole).toBe('operator');

    // Analyst cannot verify (403)
    const anaVerify = await request(app)
      .patch('/api/incidents/1/verify')
      .set('Authorization', 'Bearer ana-token-123')
      .send({});
    expect(anaVerify.status).toBe(403);

    // Legacy bearer token -> supervisor -> can delete (200)
    const supDelete = await request(app)
      .delete('/api/incidents')
      .set('Authorization', `Bearer ${process.env.API_BEARER_TOKEN}`);
    expect(supDelete.status).toBe(200);
    expect(supDelete.body.actor.role).toBe('supervisor');
    expect(supDelete.body.actor.authMode).toBe('legacy_bearer');

    // DB-seeded user token lookup
    const repo = new SqliteRepository({ dbPath: ':memory:' });
    try {
      seedDatabase(repo, { nodeEnv: 'development' });
      const fakeReq = {
        headers: { authorization: 'Bearer demo-operator-local-token' },
      } as unknown as express.Request;
      const resolved = resolveActor(fakeReq, repo);
      expect(resolved?.role).toBe('operator');
      expect(resolved?.authMode).toBe('user_token');
      expect(hasValidBearer(fakeReq, repo)).toBe(true);
    } finally {
      repo.close();
    }
  });
});

describe('Upload Security & Pure-TS Video Metadata Inspection', () => {
  it('validates magic bytes, computes SHA-256, prevents path traversal, and stores valid uploads safely', () => {
    const uploadDir = makeTempDir();
    const pngBytes = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    ]);
    const expectedSha = crypto
      .createHash('sha256')
      .update(pngBytes)
      .digest('hex');

    const saved = validateAndStoreMediaAttachment(
      {
        modality: 'image',
        filename: '../../etc/passwd/flood-evidence.png',
        mimeType: 'image/png',
        sizeBytes: pngBytes.length,
        base64Data: pngBytes.toString('base64'),
      },
      { uploadDir, stripBase64AfterPersist: true },
    );

    expect(saved.sha256).toBe(expectedSha);
    expect(saved.base64Data).toBeUndefined();
    expect(saved.storageUri).toBeDefined();
    expect(
      path.resolve(saved.storageUri!).startsWith(path.resolve(uploadDir)),
    ).toBe(true);
    expect(fs.existsSync(saved.storageUri!)).toBe(true);
  });

  it('rejects spoofed magic bytes, disallowed MIME types, and oversized attachments', () => {
    const uploadDir = makeTempDir();
    const fakeExe = Buffer.from('MZ executable masquerading as png');

    expect(() =>
      validateAndStoreMediaAttachment(
        {
          modality: 'image',
          filename: 'bad.png',
          mimeType: 'image/png',
          sizeBytes: fakeExe.length,
          base64Data: fakeExe.toString('base64'),
        },
        { uploadDir },
      ),
    ).toThrow(UploadValidationError);

    expect(() =>
      validateAndStoreMediaAttachment(
        {
          modality: 'image',
          filename: 'huge.jpg',
          mimeType: 'image/jpeg',
          sizeBytes: MAX_IMAGE_BYTES + 1,
        },
        { uploadDir },
      ),
    ).toThrow(/exceeds maximum size/i);

    expect(() =>
      validateAndStoreMediaAttachment(
        {
          modality: 'image',
          filename: 'script.svg',
          mimeType: 'image/svg+xml',
          sizeBytes: 128,
        },
        { uploadDir },
      ),
    ).toThrow(/Unsupported media MIME/i);

    expect(
      validateMagicBytes(Buffer.from([0x4f, 0x67, 0x67, 0x53]), 'audio/ogg'),
    ).toBe(true);
    expect(
      validateMagicBytes(Buffer.from([0x49, 0x44, 0x33, 0x04]), 'audio/mp3'),
    ).toBe(true);
  });

  it('extracts duration, width, and height from MP4 and WebM containers in pure TypeScript', async () => {
    const uploadDir = makeTempDir();

    const mp4Buf = buildSyntheticMp4(14.5, 1920, 1080);
    const mp4Meta = inspectVideoContainerMetadata(mp4Buf, 'video/mp4');
    expect(mp4Meta.durationSec).toBeCloseTo(14.5, 1);
    expect(mp4Meta.width).toBe(1920);
    expect(mp4Meta.height).toBe(1080);

    const webmBuf = buildSyntheticWebm(8.25, 1280, 720);
    const webmMeta = inspectVideoContainerMetadata(webmBuf, 'video/webm');
    expect(webmMeta.durationSec).toBeCloseTo(8.25, 1);
    expect(webmMeta.width).toBe(1280);
    expect(webmMeta.height).toBe(720);

    // Middleware integration check
    const app = express();
    app.use(express.json({ limit: '5mb' }));
    app.post(
      '/upload',
      validateMediaUploadMiddleware({
        uploadDir,
        stripBase64AfterPersist: true,
      }),
      (req, res) => {
        res.status(200).json({ attachments: req.body.attachments });
      },
    );

    const okRes = await request(app)
      .post('/upload')
      .send({
        attachments: [
          {
            modality: 'video',
            filename: 'surge-clip.mp4',
            mimeType: 'video/mp4',
            sizeBytes: mp4Buf.length,
            base64Data: mp4Buf.toString('base64'),
          },
        ],
      });
    expect(okRes.status).toBe(200);
    expect(okRes.body.attachments[0].metadata.width).toBe(1920);
    expect(okRes.body.attachments[0].metadata.durationSec).toBeCloseTo(14.5, 1);

    const badRes = await request(app)
      .post('/upload')
      .send({
        attachments: [
          {
            modality: 'video',
            filename: 'spoofed.mp4',
            mimeType: 'video/mp4',
            sizeBytes: 12,
            base64Data: Buffer.from('not-an-mp4-clip').toString('base64'),
          },
        ],
      });
    expect(badRes.status).toBe(400);
  });
});
