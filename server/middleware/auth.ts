import crypto, { timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import {
  UserRoleSchema,
  type AuthActor,
  type UserRole,
} from '../../shared/index.js';
import type { CrisisRepository } from '../db/schema.js';

declare module 'express-serve-static-core' {
  interface Request {
    actor?: AuthActor;
  }
}

/** Minimum bearer-token length accepted in production (about 192 bits of base64). */
export const MIN_PRODUCTION_TOKEN_LENGTH = 32;

const HEALTH_PATH_RE = /^\/health\/?$/i;

interface ConfiguredUserEntry {
  id: string;
  role: UserRole;
  displayName: string;
  tokenHash: Buffer;
}

function sha256Buffer(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function timingSafeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/** Treats NODE_ENV values like "production", "Production " or "prod" as production. */
function isProductionEnv(env: NodeJS.ProcessEnv): boolean {
  const value = (env.NODE_ENV ?? '').trim().toLowerCase();
  return value === 'production' || value === 'prod';
}

/**
 * Fails fast when a production deployment would boot without auth or with a
 * guessable token. Demo mode (open endpoints) stays available in development
 * and test environments.
 */
export function assertProductionAuthConfig(
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (!isProductionEnv(env)) return;
  const token = env.API_BEARER_TOKEN?.trim() ?? '';
  if (!token) {
    throw new Error(
      'API_BEARER_TOKEN is required in production. Set it to enable bearer ' +
        'auth, or run with NODE_ENV=development for the open demo mode.',
    );
  }
  if (token.length < MIN_PRODUCTION_TOKEN_LENGTH) {
    throw new Error(
      `API_BEARER_TOKEN must be at least ${MIN_PRODUCTION_TOKEN_LENGTH} ` +
        'characters in production (e.g. `openssl rand -base64 32`).',
    );
  }
}

function parseConfiguredUsers(
  rawJson: string | undefined,
): ConfiguredUserEntry[] {
  if (!rawJson?.trim()) return [];
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    const entries: ConfiguredUserEntry[] = [];

    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const token = typeof rec.token === 'string' ? rec.token : '';
        const roleParsed = UserRoleSchema.safeParse(rec.role);
        if (!token || !roleParsed.success) continue;
        entries.push({
          id:
            typeof rec.id === 'string' && rec.id.trim()
              ? rec.id.trim()
              : `user-${entries.length + 1}`,
          role: roleParsed.data,
          displayName:
            typeof rec.displayName === 'string' && rec.displayName.trim()
              ? rec.displayName.trim()
              : roleParsed.data,
          tokenHash: sha256Buffer(token),
        });
      }
      return entries;
    }

    if (parsed && typeof parsed === 'object') {
      for (const [token, info] of Object.entries(
        parsed as Record<string, unknown>,
      )) {
        if (!token || !info || typeof info !== 'object') continue;
        const rec = info as Record<string, unknown>;
        const roleParsed = UserRoleSchema.safeParse(rec.role);
        if (!roleParsed.success) continue;
        entries.push({
          id:
            typeof rec.id === 'string' && rec.id.trim()
              ? rec.id.trim()
              : `user-${entries.length + 1}`,
          role: roleParsed.data,
          displayName:
            typeof rec.displayName === 'string' && rec.displayName.trim()
              ? rec.displayName.trim()
              : roleParsed.data,
          tokenHash: sha256Buffer(token),
        });
      }
    }

    return entries;
  } catch {
    return [];
  }
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header) return null;
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length);
  return token.length > 0 ? token : null;
}

export function isAuthEnforced(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (env.API_BEARER_TOKEN) return true;
  return parseConfiguredUsers(env.AUTH_USERS_JSON).length > 0;
}

/**
 * Resolves the authenticated actor from:
 * 1) `API_BEARER_TOKEN` (legacy shared bearer -> `supervisor`),
 * 2) `AUTH_USERS_JSON` role-scoped tokens,
 * 3) optional `CrisisRepository` `users` table (SHA-256 token lookup), or
 * 4) open demo mode when neither `API_BEARER_TOKEN` nor `AUTH_USERS_JSON` is set.
 */
export function resolveActor(
  req: Request,
  repo?: CrisisRepository | null,
): AuthActor | null {
  const envToken = process.env.API_BEARER_TOKEN;
  const configuredUsers = parseConfiguredUsers(process.env.AUTH_USERS_JSON);
  const providedToken = extractBearerToken(req);

  if (providedToken) {
    if (envToken && timingSafeTokenEquals(providedToken, envToken)) {
      return {
        id: 'system-operator',
        role: 'supervisor',
        displayName: 'System Supervisor',
        authMode: 'legacy_bearer',
      };
    }

    const providedHash = sha256Buffer(providedToken);
    for (const user of configuredUsers) {
      if (
        providedHash.length === user.tokenHash.length &&
        timingSafeEqual(providedHash, user.tokenHash)
      ) {
        return {
          id: user.id,
          role: user.role,
          displayName: user.displayName,
          authMode: 'user_token',
        };
      }
    }

    if (repo && repo.configured) {
      try {
        const dbUser = repo.findUserByTokenHash(providedHash.toString('hex'));
        if (dbUser) {
          return {
            id: dbUser.id,
            role: dbUser.role,
            displayName: dbUser.displayName,
            authMode: 'user_token',
          };
        }
      } catch {
        // Ignore DB lookup errors during auth resolution
      }
    }

    if (envToken || configuredUsers.length > 0) {
      return null;
    }
  }

  if (envToken || configuredUsers.length > 0) {
    return null;
  }

  return {
    id: 'demo-operator',
    role: 'supervisor',
    displayName: 'Demo Supervisor',
    authMode: 'demo_open',
  };
}

/**
 * Timing-safe bearer-token check. Returns false both when no token is
 * configured (open demo mode) and when the header does not match, so
 * callers can never distinguish "auth off" from "auth failed" by timing.
 */
export function hasValidBearer(
  req: Request,
  repo?: CrisisRepository | null,
): boolean {
  const envToken = process.env.API_BEARER_TOKEN;
  const configuredUsers = parseConfiguredUsers(process.env.AUTH_USERS_JSON);
  if (!envToken && configuredUsers.length === 0) {
    return false;
  }
  const actor = resolveActor(req, repo);
  return actor !== null && actor.authMode !== 'demo_open';
}

export function requireBearerAuth(options?: {
  repository?: CrisisRepository | null;
}): RequestHandler {
  const publicRead =
    process.env.API_PUBLIC_READ === '1' ||
    process.env.API_PUBLIC_READ === 'true';

  return (req: Request, res: Response, next: NextFunction): void => {
    const authEnforced = isAuthEnforced();
    if (!authEnforced || req.method === 'OPTIONS') {
      req.actor =
        resolveActor(req, options?.repository) ?? {
          id: 'demo-operator',
          role: 'supervisor',
          displayName: 'Demo Supervisor',
          authMode: 'demo_open',
        };
      next();
      return;
    }

    const isRead = req.method === 'GET' || req.method === 'HEAD';
    if (isRead && (publicRead || HEALTH_PATH_RE.test(req.path))) {
      const actor = resolveActor(req, options?.repository);
      if (actor) {
        req.actor = actor;
      }
      next();
      return;
    }

    const actor = resolveActor(req, options?.repository);
    if (actor) {
      req.actor = actor;
      next();
      return;
    }

    res
      .status(401)
      .json({ error: 'Unauthorized: missing or invalid bearer token' });
  };
}

/**
 * Enforces RBAC roles on sensitive routes. Preserves open demo mode unless
 * auth is enforced or a scoped user token was explicitly presented.
 */
export function requireRole(
  ...allowedRoles: readonly UserRole[]
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const actor = req.actor ?? resolveActor(req);
    if (!actor) {
      res
        .status(401)
        .json({ error: 'Unauthorized: missing or invalid bearer token' });
      return;
    }
    req.actor = actor;

    if (!allowedRoles.includes(actor.role)) {
      res.status(403).json({
        error: `Forbidden: role '${actor.role}' is not permitted for this action`,
        requiredRoles: allowedRoles,
        actorRole: actor.role,
      });
      return;
    }

    next();
  };
}
