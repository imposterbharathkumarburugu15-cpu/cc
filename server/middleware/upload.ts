import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import {
  MediaAttachmentInputSchema,
  sanitizeUploadFilename,
  type MediaAttachmentInput,
  type MediaMetadata,
  type MediaModality,
} from '../../shared/index.js';

export const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB
export const MAX_AUDIO_BYTES = 10 * 1024 * 1024; // 10 MB
export const MAX_VIDEO_BYTES = 25 * 1024 * 1024; // 25 MB

export const ALLOWED_MEDIA_MIME_LIMITS: Readonly<
  Record<string, { modality: MediaModality; maxBytes: number }>
> = {
  'image/jpeg': { modality: 'image', maxBytes: MAX_IMAGE_BYTES },
  'image/png': { modality: 'image', maxBytes: MAX_IMAGE_BYTES },
  'image/webp': { modality: 'image', maxBytes: MAX_IMAGE_BYTES },
  'audio/wav': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'audio/wave': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'audio/mp3': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'audio/mpeg': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'audio/ogg': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'audio/webm': { modality: 'audio', maxBytes: MAX_AUDIO_BYTES },
  'video/mp4': { modality: 'video', maxBytes: MAX_VIDEO_BYTES },
  'video/webm': { modality: 'video', maxBytes: MAX_VIDEO_BYTES },
};

export class UploadValidationError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'UploadValidationError';
    this.statusCode = statusCode;
  }
}

export function validateMagicBytes(buffer: Buffer, mimeType: string): boolean {
  if (buffer.length < 4) return false;
  const mime = mimeType.toLowerCase().trim();

  switch (mime) {
    case 'image/jpeg':
      return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
    case 'image/png':
      return (
        buffer.length >= 8 &&
        buffer[0] === 0x89 &&
        buffer[1] === 0x50 &&
        buffer[2] === 0x4e &&
        buffer[3] === 0x47 &&
        buffer[4] === 0x0d &&
        buffer[5] === 0x0a &&
        buffer[6] === 0x1a &&
        buffer[7] === 0x0a
      );
    case 'image/webp':
      return (
        buffer.length >= 12 &&
        buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
        buffer.subarray(8, 12).toString('ascii') === 'WEBP'
      );
    case 'audio/wav':
    case 'audio/wave':
      return (
        buffer.length >= 12 &&
        buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
        buffer.subarray(8, 12).toString('ascii') === 'WAVE'
      );
    case 'audio/mp3':
    case 'audio/mpeg':
      return (
        (buffer[0] === 0x49 && buffer[1] === 0x44 && buffer[2] === 0x33) ||
        (buffer[0] === 0xff && (buffer[1]! & 0xe0) === 0xe0)
      );
    case 'audio/ogg':
      return buffer.subarray(0, 4).toString('ascii') === 'OggS';
    case 'audio/webm':
    case 'video/webm':
      return (
        buffer[0] === 0x1a &&
        buffer[1] === 0x45 &&
        buffer[2] === 0xdf &&
        buffer[3] === 0xa3
      );
    case 'video/mp4':
      return (
        buffer.length >= 8 &&
        buffer.subarray(4, 8).toString('ascii') === 'ftyp'
      );
    default:
      return false;
  }
}

export function inspectMp4Metadata(buffer: Buffer): Partial<MediaMetadata> {
  const result: Partial<MediaMetadata> = {};

  function walkBoxes(start: number, end: number): void {
    let offset = start;
    while (offset + 8 <= end) {
      let boxSize = buffer.readUInt32BE(offset);
      const boxType = buffer.subarray(offset + 4, offset + 8).toString('ascii');
      let headerSize = 8;

      if (boxSize === 1) {
        if (offset + 16 > end) break;
        const hi = buffer.readUInt32BE(offset + 8);
        const lo = buffer.readUInt32BE(offset + 12);
        boxSize = hi * 0x100000000 + lo;
        headerSize = 16;
      } else if (boxSize === 0) {
        boxSize = end - offset;
      }

      if (boxSize < headerSize || offset + boxSize > end) break;
      const bodyStart = offset + headerSize;
      const boxEnd = offset + boxSize;

      if (boxType === 'mvhd' && bodyStart + 20 <= boxEnd) {
        const version = buffer[bodyStart];
        if (version === 0 && bodyStart + 20 <= boxEnd) {
          const timescale = buffer.readUInt32BE(bodyStart + 12);
          const duration = buffer.readUInt32BE(bodyStart + 16);
          if (timescale > 0) {
            result.durationSec = Math.round((duration / timescale) * 100) / 100;
          }
        } else if (version === 1 && bodyStart + 32 <= boxEnd) {
          const timescale = buffer.readUInt32BE(bodyStart + 20);
          const durHi = buffer.readUInt32BE(bodyStart + 24);
          const durLo = buffer.readUInt32BE(bodyStart + 28);
          const duration = durHi * 0x100000000 + durLo;
          if (timescale > 0) {
            result.durationSec = Math.round((duration / timescale) * 100) / 100;
          }
        }
      } else if (boxType === 'tkhd' && bodyStart + 84 <= boxEnd) {
        const version = buffer[bodyStart];
        const dimsOffset = version === 1 ? bodyStart + 88 : bodyStart + 76;
        if (dimsOffset + 8 <= boxEnd) {
          const width = buffer.readUInt16BE(dimsOffset);
          const height = buffer.readUInt16BE(dimsOffset + 4);
          if (width > 0 && height > 0) {
            result.width = Math.max(result.width ?? 0, width);
            result.height = Math.max(result.height ?? 0, height);
          }
        }
      } else if (boxType === 'moov' || boxType === 'trak') {
        walkBoxes(bodyStart, boxEnd);
      }

      offset = boxEnd;
    }
  }

  walkBoxes(0, buffer.length);
  return result;
}

function readEbmlVint(
  buffer: Buffer,
  offset: number,
  maskLeadingBit: boolean,
): { value: number; length: number } | null {
  if (offset >= buffer.length) return null;
  const first = buffer[offset]!;
  if (first === 0) return null;
  let length = 1;
  let mask = 0x80;
  while (length <= 8 && (first & mask) === 0) {
    mask >>= 1;
    length += 1;
  }
  if (length > 8 || offset + length > buffer.length) return null;
  let value = maskLeadingBit ? first & ~mask : first;
  for (let i = 1; i < length; i += 1) {
    value = value * 256 + buffer[offset + i]!;
  }
  return { value, length };
}

function readUIntBE(buffer: Buffer, offset: number, length: number): number {
  let value = 0;
  for (let i = 0; i < length; i += 1) {
    value = value * 256 + buffer[offset + i]!;
  }
  return value;
}

const WEBM_CONTAINERS = new Set([
  0x18538067, // Segment
  0x1549a966, // Info
  0x1654ae6b, // Tracks
  0xae, // TrackEntry
  0xe0, // Video
]);

export function inspectWebmMetadata(buffer: Buffer): Partial<MediaMetadata> {
  const result: Partial<MediaMetadata> = {};
  let timecodeScaleNs = 1_000_000;
  let rawDuration: number | null = null;

  function scanElements(start: number, end: number, depth: number): void {
    if (depth > 8) return;
    let offset = start;
    while (offset < end) {
      const idToken = readEbmlVint(buffer, offset, false);
      if (!idToken) break;
      const sizeToken = readEbmlVint(buffer, offset + idToken.length, true);
      if (!sizeToken) break;

      const dataStart = offset + idToken.length + sizeToken.length;
      const dataEnd = Math.min(end, dataStart + sizeToken.value);
      if (dataEnd < dataStart) break;

      if (WEBM_CONTAINERS.has(idToken.value)) {
        scanElements(dataStart, dataEnd, depth + 1);
      } else if (
        idToken.value === 0x2ad7b1 &&
        sizeToken.value > 0 &&
        sizeToken.value <= 8 &&
        dataStart + sizeToken.value <= end &&
        dataStart + sizeToken.value <= buffer.length
      ) {
        timecodeScaleNs = readUIntBE(buffer, dataStart, sizeToken.value);
      } else if (idToken.value === 0x4489) {
        if (
          sizeToken.value === 4 &&
          dataStart + 4 <= end &&
          dataStart + 4 <= buffer.length
        ) {
          rawDuration = buffer.readFloatBE(dataStart);
        } else if (
          sizeToken.value === 8 &&
          dataStart + 8 <= end &&
          dataStart + 8 <= buffer.length
        ) {
          rawDuration = buffer.readDoubleBE(dataStart);
        }
      } else if (
        idToken.value === 0xb0 &&
        sizeToken.value > 0 &&
        sizeToken.value <= 4 &&
        dataStart + sizeToken.value <= end &&
        dataStart + sizeToken.value <= buffer.length
      ) {
        const w = readUIntBE(buffer, dataStart, sizeToken.value);
        if (w > 0) result.width = w;
      } else if (
        idToken.value === 0xba &&
        sizeToken.value > 0 &&
        sizeToken.value <= 4 &&
        dataStart + sizeToken.value <= end &&
        dataStart + sizeToken.value <= buffer.length
      ) {
        const h = readUIntBE(buffer, dataStart, sizeToken.value);
        if (h > 0) result.height = h;
      }

      if (sizeToken.value === 0 && !WEBM_CONTAINERS.has(idToken.value)) {
        offset = dataStart;
      } else {
        offset = dataEnd;
      }
    }
  }

  scanElements(0, buffer.length, 0);
  if (rawDuration !== null && timecodeScaleNs > 0) {
    const sec = (rawDuration * timecodeScaleNs) / 1_000_000_000;
    if (Number.isFinite(sec) && sec >= 0) {
      result.durationSec = Math.round(sec * 100) / 100;
    }
  }
  return result;
}

export function inspectVideoContainerMetadata(
  buffer: Buffer,
  mimeType: string,
): Partial<MediaMetadata> {
  const mime = mimeType.toLowerCase().trim();
  if (mime === 'video/mp4') {
    return inspectMp4Metadata(buffer);
  }
  if (mime === 'video/webm' || mime === 'audio/webm') {
    return inspectWebmMetadata(buffer);
  }
  return {};
}

export function resolveSafeUploadPath(
  uploadDir: string,
  filename: string,
  id: string,
): string {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
    throw new UploadValidationError(
      'Invalid attachment id (path traversal blocked)',
      400,
    );
  }
  const baseDir = path.resolve(uploadDir);
  const safeName = sanitizeUploadFilename(filename);
  const target = path.resolve(baseDir, `${id}-${safeName}`);
  if (!target.startsWith(`${baseDir}${path.sep}`)) {
    throw new UploadValidationError('Invalid upload path (path traversal blocked)', 400);
  }
  return target;
}

export interface ProcessUploadOptions {
  uploadDir?: string;
  persistFile?: boolean;
  stripBase64AfterPersist?: boolean;
}

export function validateAndStoreMediaAttachment(
  rawInput: unknown,
  options: ProcessUploadOptions = {},
): MediaAttachmentInput {
  const parsed = MediaAttachmentInputSchema.safeParse(rawInput);
  if (!parsed.success) {
    throw new UploadValidationError(
      `Invalid media attachment: ${parsed.error.issues[0]?.message ?? 'schema error'}`,
      400,
    );
  }

  const attachment = parsed.data;
  const mime = attachment.mimeType.toLowerCase().trim();
  const rule = ALLOWED_MEDIA_MIME_LIMITS[mime];
  if (!rule) {
    throw new UploadValidationError(
      `Unsupported media MIME type '${attachment.mimeType}'`,
      400,
    );
  }
  if (rule.modality !== attachment.modality) {
    throw new UploadValidationError(
      `Modality '${attachment.modality}' does not match MIME type '${attachment.mimeType}'`,
      400,
    );
  }
  if (attachment.sizeBytes > rule.maxBytes) {
    throw new UploadValidationError(
      `Attachment exceeds maximum size (${rule.maxBytes} bytes) for ${mime}`,
      413,
    );
  }

  const safeFilename = sanitizeUploadFilename(attachment.filename);
  const id = attachment.id ?? crypto.randomUUID();
  let sha256 = attachment.sha256;
  let storageUri = attachment.storageUri;
  let containerMeta: Partial<MediaMetadata> = {};

  if (attachment.base64Data) {
    const cleanB64 = attachment.base64Data.replace(/^data:[^;]+;base64,/, '');
    const buffer = Buffer.from(cleanB64, 'base64');
    if (buffer.length === 0) {
      throw new UploadValidationError('Empty media payload', 400);
    }
    if (buffer.length > rule.maxBytes) {
      throw new UploadValidationError(
        `Decoded attachment exceeds maximum size (${rule.maxBytes} bytes) for ${mime}`,
        413,
      );
    }
    if (!validateMagicBytes(buffer, mime)) {
      throw new UploadValidationError(
        `File content magic bytes do not match declared MIME type '${mime}'`,
        400,
      );
    }

    sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    if (attachment.modality === 'video' || mime === 'audio/webm') {
      containerMeta = inspectVideoContainerMetadata(buffer, mime);
    }

    if (options.persistFile !== false) {
      const uploadDir =
        options.uploadDir ??
        (process.env.UPLOAD_DIR?.trim() || './data/uploads');
      const targetPath = resolveSafeUploadPath(uploadDir, safeFilename, id);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, buffer);
      storageUri = targetPath;
    }
  }

  if (attachment.sampledFrames) {
    for (const frame of attachment.sampledFrames) {
      const frameBuf = Buffer.from(
        frame.base64Data.replace(/^data:[^;]+;base64,/, ''),
        'base64',
      );
      if (frameBuf.length > MAX_IMAGE_BYTES) {
        throw new UploadValidationError(
          'Sampled video frame exceeds 5MB limit',
          413,
        );
      }
      if (!validateMagicBytes(frameBuf, frame.mimeType)) {
        throw new UploadValidationError(
          `Sampled frame magic bytes do not match '${frame.mimeType}'`,
          400,
        );
      }
    }
  }

  const mergedMetadata: MediaMetadata | undefined =
    attachment.metadata || Object.keys(containerMeta).length > 0
      ? {
          ...containerMeta,
          ...attachment.metadata,
          frameCountSampled:
            attachment.metadata?.frameCountSampled ??
            attachment.sampledFrames?.length,
        }
      : undefined;

  return {
    ...attachment,
    id,
    filename: safeFilename,
    mimeType: mime,
    sha256,
    storageUri,
    metadata: mergedMetadata,
    base64Data: options.stripBase64AfterPersist
      ? undefined
      : attachment.base64Data,
  };
}

/**
 * Express middleware that validates `req.body.attachments` (when present)
 * against strict MIME/size/magic-byte allowlists before route handlers run.
 */
export function validateMediaUploadMiddleware(
  options: ProcessUploadOptions = {},
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    try {
      const body = req.body as Record<string, unknown> | undefined;
      if (!body || !Array.isArray(body.attachments)) {
        next();
        return;
      }
      if (body.attachments.length > 4) {
        res.status(400).json({ error: 'Maximum 4 media attachments per report' });
        return;
      }
      body.attachments = body.attachments.map((att) =>
        validateAndStoreMediaAttachment(att, options),
      );
      next();
    } catch (err) {
      if (err instanceof UploadValidationError) {
        res.status(err.statusCode).json({ error: err.message });
        return;
      }
      next(err);
    }
  };
}
