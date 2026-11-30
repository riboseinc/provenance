import type { Env } from "./env";
import { parseOsvRescanRecord, type OsvRescanRecord } from "./kernel/vulnerabilities";

export type CacheEntry = {
  payload: string;
  etag?: string;
};

export interface EphemeralCache {
  get(key: string): Promise<CacheEntry | undefined>;
  put(key: string, entry: CacheEntry, ttlSeconds: number): Promise<void>;
}

/**
 * Ephemeral cache backed by KV, D1, or per-isolate memory.
 * All cached data is disposable and rebuildable from upstream sources of truth.
 */
export function createEphemeralCache(env: Env, nowMs: () => number = Date.now): EphemeralCache {
  const memory = new Map<string, { entry: CacheEntry; expiresAt: number }>();

  return {
    async get(key: string): Promise<CacheEntry | undefined> {
      const now = nowMs();

      // 1. Check KV if bound
      if (env.CACHE) {
        try {
          const raw = await env.CACHE.get(key);
          if (raw) {
            const parsed = JSON.parse(raw) as CacheEntry;
            if (typeof parsed?.payload === "string") return parsed;
          }
        } catch {
          // Cache read errors degrade cleanly to cache miss
        }
      }

      // 2. Check D1 if bound
      if (env.DB) {
        try {
          const row = await env.DB.prepare(
            "SELECT payload, etag, expires_at FROM ephemeral_cache WHERE cache_key = ?1",
          )
            .bind(key)
            .first<{ payload: string; etag: string | null; expires_at: number }>();
          if (row && row.expires_at > now) {
            return {
              payload: row.payload,
              etag: row.etag ?? undefined,
            };
          }
        } catch {
          // Cache read errors degrade cleanly to cache miss
        }
      }

      // 3. Per-isolate memory fallback
      const hit = memory.get(key);
      if (hit && hit.expiresAt > now) {
        return hit.entry;
      }
      memory.delete(key);
      return undefined;
    },

    async put(key: string, entry: CacheEntry, ttlSeconds: number): Promise<void> {
      const now = nowMs();
      const expiresAt = now + ttlSeconds * 1000;
      memory.set(key, { entry, expiresAt });

      if (env.CACHE) {
        try {
          await env.CACHE.put(key, JSON.stringify(entry), {
            expirationTtl: Math.max(60, ttlSeconds),
          });
        } catch {
          // Ephemeral cache write failure is non-fatal
        }
      }

      if (env.DB) {
        try {
          await env.DB.prepare(
            `INSERT INTO ephemeral_cache (cache_key, payload, etag, expires_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(cache_key) DO UPDATE SET
               payload = excluded.payload,
               etag = excluded.etag,
               expires_at = excluded.expires_at,
               updated_at = excluded.updated_at`,
          )
            .bind(key, entry.payload, entry.etag ?? null, expiresAt, now)
            .run();
        } catch {
          // Ephemeral cache write failure is non-fatal
        }
      }
    },
  };
}

const RESCAN_KEY_PREFIX = "osv:rescan:";

function rescanCacheKey(repo: string, tag: string): string {
  return `${RESCAN_KEY_PREFIX}${repo}:${tag}`;
}

function rescanReleaseKey(repo: string, tag: string): string {
  return `${repo}@${tag}`;
}

/**
 * Durable-until-overwritten store for nightly OSV re-scan records.
 * Backed by KV and D1 (either may be bound); records are disposable and
 * rebuildable by re-running the scheduled scan. A save that cannot reach
 * any bound backend throws, so a scheduled run fails visibly instead of
 * silently losing its result.
 */
export interface OsvRescanStore {
  save(record: OsvRescanRecord): Promise<void>;
  load(repo: string, tag: string): Promise<OsvRescanRecord | undefined>;
}

export function createOsvRescanStore(
  env: Env,
  nowMs: () => number = Date.now,
): OsvRescanStore {
  const memory = new Map<string, OsvRescanRecord>();

  return {
    async save(record: OsvRescanRecord): Promise<void> {
      const key = rescanCacheKey(record.repo, record.tag);
      const payload = JSON.stringify(record);
      const scannedAtMs = Date.parse(record.scannedAt);

      let boundBackend = false;
      let persisted = false;

      if (env.CACHE) {
        boundBackend = true;
        try {
          await env.CACHE.put(key, payload);
          persisted = true;
        } catch {
          // Fall through to the D1 backend below
        }
      }

      if (env.DB) {
        boundBackend = true;
        try {
          await env.DB.prepare(
            `INSERT INTO osv_rescan (release_key, payload, scanned_at, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(release_key) DO UPDATE SET
               payload = excluded.payload,
               scanned_at = excluded.scanned_at,
               updated_at = excluded.updated_at`,
          )
            .bind(rescanReleaseKey(record.repo, record.tag), payload, scannedAtMs, nowMs())
            .run();
          persisted = true;
        } catch {
          // Fall through; failure is reported below when no backend accepted the record
        }
      }

      if (boundBackend && !persisted) {
        throw new Error(
          `Failed to persist OSV rescan record for ${record.repo}@${record.tag}.`,
        );
      }
      memory.set(key, record);
    },

    async load(repo: string, tag: string): Promise<OsvRescanRecord | undefined> {
      const key = rescanCacheKey(repo, tag);

      if (env.CACHE) {
        try {
          const raw = await env.CACHE.get(key);
          if (raw) {
            const record = parseOsvRescanRecord(raw);
            if (record) return record;
          }
        } catch {
          // Cache read errors degrade cleanly to the next backend
        }
      }

      if (env.DB) {
        try {
          const row = await env.DB.prepare(
            "SELECT payload FROM osv_rescan WHERE release_key = ?1",
          )
            .bind(rescanReleaseKey(repo, tag))
            .first<{ payload: string }>();
          if (row) {
            const record = parseOsvRescanRecord(row.payload);
            if (record) return record;
          }
        } catch {
          // Cache read errors degrade cleanly to the next backend
        }
      }

      return memory.get(key);
    },
  };
}
