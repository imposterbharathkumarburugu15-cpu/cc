import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { CrisisRepository, PurgeResult } from './schema.js';

export interface RetentionConfig {
  retentionDays: number;
  mediaRetentionHours: number;
  uploadDir: string;
  now?: Date;
}

export interface RetentionRunSummary extends PurgeResult {
  filesRemoved: number;
  ranAt: string;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function getRetentionConfig(
  overrides: Partial<RetentionConfig> = {},
): RetentionConfig {
  return {
    retentionDays:
      overrides.retentionDays ??
      parsePositiveInt(process.env.RETENTION_DAYS, 30),
    mediaRetentionHours:
      overrides.mediaRetentionHours ??
      parsePositiveInt(process.env.MEDIA_RETENTION_HOURS, 72),
    uploadDir:
      overrides.uploadDir ??
      (process.env.UPLOAD_DIR?.trim() || './data/uploads'),
    now: overrides.now,
  };
}

function isPathInsideDir(targetPath: string, baseDir: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  return (
    resolvedTarget === resolvedBase ||
    resolvedTarget.startsWith(`${resolvedBase}${path.sep}`)
  );
}

export function runRetentionPurge(
  repo: CrisisRepository,
  overrides: Partial<RetentionConfig> = {},
): RetentionRunSummary {
  const cfg = getRetentionConfig(overrides);
  const now = cfg.now ?? new Date();
  const nowIso = now.toISOString();
  const modelRunCutoffIso = new Date(
    now.getTime() - cfg.retentionDays * 24 * 60 * 60 * 1000,
  ).toISOString();
  const simulationCutoffIso = modelRunCutoffIso;
  const mediaFileCutoffMs =
    now.getTime() - cfg.mediaRetentionHours * 60 * 60 * 1000;

  let filesRemoved = 0;

  if (repo.configured) {
    const expiredMedia = repo.listExpiredMedia(nowIso);
    for (const item of expiredMedia) {
      if (!item.storageUri) continue;
      const candidatePath = path.isAbsolute(item.storageUri)
        ? item.storageUri
        : path.resolve(cfg.uploadDir, path.basename(item.storageUri));
      if (
        isPathInsideDir(candidatePath, cfg.uploadDir) &&
        fs.existsSync(candidatePath)
      ) {
        fs.rmSync(candidatePath, { force: true });
        filesRemoved += 1;
      }
    }
  }

  // Also sweep orphaned stale files in uploadDir older than MEDIA_RETENTION_HOURS
  const resolvedUploadDir = path.resolve(cfg.uploadDir);
  if (fs.existsSync(resolvedUploadDir)) {
    for (const entry of fs.readdirSync(resolvedUploadDir, {
      withFileTypes: true,
    })) {
      if (!entry.isFile()) continue;
      const filePath = path.join(resolvedUploadDir, entry.name);
      try {
        const stat = fs.statSync(filePath);
        if (stat.mtimeMs <= mediaFileCutoffMs) {
          fs.rmSync(filePath, { force: true });
          filesRemoved += 1;
        }
      } catch {
        // Ignore transient file stat race
      }
    }
  }

  const dbPurge = repo.configured
    ? repo.purgeExpiredRecords({
        modelRunCutoffIso,
        nowIso,
        simulationCutoffIso,
      })
    : {
        modelRunsDeleted: 0,
        idempotencyDeleted: 0,
        expiredMediaDeleted: 0,
        simulatedIncidentsDeleted: 0,
      };

  const summary: RetentionRunSummary = {
    ...dbPurge,
    filesRemoved,
    ranAt: nowIso,
  };

  if (repo.configured) {
    repo.appendAuditLog({
      id: crypto.randomUUID(),
      actorId: 'system-retention',
      actorRole: 'admin',
      action: 'retention_purge',
      entityType: 'system',
      entityId: 'retention-policy',
      details: {
        retentionDays: cfg.retentionDays,
        mediaRetentionHours: cfg.mediaRetentionHours,
        ...summary,
      },
      requestId: null,
      createdAt: nowIso,
    });
  }

  return summary;
}

export function startRetentionScheduler(
  repo: CrisisRepository,
  intervalMs = 60 * 60 * 1000,
  overrides: Partial<RetentionConfig> = {},
): () => void {
  const timer = setInterval(() => {
    try {
      runRetentionPurge(repo, overrides);
    } catch {
      // Keep scheduler alive on transient cleanup error
    }
  }, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}
