import { describe, expect, it } from "vitest";
import { createApp, runNightlyRescan } from "../src/app";
import { createOsvRescanStore } from "../src/cache";
import type { Env } from "../src/env";
import worker, { createScheduledRescanRunner } from "../src/index";
import { parseSbom } from "../src/kernel/sbom";
import {
  buildOsvRescanRecord,
  formatUtcTimestamp,
  parseOsvRescanRecord,
} from "../src/kernel/vulnerabilities";
import {
  makeFakeD1,
  makeFakeKv,
  makeHttpFixture,
  SAMPLE_CDX17,
  SAMPLE_GHSA_ADVISORIES,
  SAMPLE_OSV_ADVISORIES,
} from "./fixtures";

const T1 = Date.UTC(2026, 10, 25, 3, 17, 0); // 2026-11-25T03:17:00.000Z
const T2 = Date.UTC(2026, 10, 26, 3, 17, 0); // 2026-11-26T03:17:00.000Z

function makeEnv(overrides?: Partial<Env>): Env {
  return {
    INSTANCE_NAME: "Acme Provenance",
    INSTANCE_HOST: "provenance.acme.example",
    POLICY_ORG_NAME: "Acme Software Foundation",
    POLICY_SUPPLIER_NAME: "Acme Software Foundation",
    POLICY_PURL_NAMESPACE: "acme",
    SUPPORT_CONTACT_URL: "https://acme.example/security",
    GITHUB_API_BASE: "https://github-api.example",
    OSV_API_BASE: "https://osv.example",
    CATALOG_JSON: JSON.stringify([
      {
        repo: "acme/widget",
        name: "widget",
        tier: "A",
        releaseStream: "1.x",
        description: "Acme cryptographic widget",
        osvFeedUrl: "https://feeds.example/feeds/osv.json",
        ghsaFeedUrl: "https://feeds.example/feeds/ghsa.json",
      },
      {
        repo: "acme/cli",
        name: "acme-cli",
        tier: "B",
        releaseStream: "main",
        description: "Acme CLI helper",
      },
    ]),
    DB: makeFakeD1(),
    CACHE: makeFakeKv(),
    ...overrides,
  };
}

function makeScheduledEvent(scheduledTime: number): ScheduledController {
  return {
    type: "scheduled",
    cron: "17 3 * * *",
    scheduledTime,
    noRetry() {},
  } as unknown as ScheduledController;
}

const fakeCtx = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

function makeSampleRecord(scannedAtMs: number) {
  return buildOsvRescanRecord({
    repo: "acme/widget",
    tag: "v1.2.3",
    components: parseSbom(SAMPLE_CDX17).components,
    osvAdvisories: SAMPLE_OSV_ADVISORIES,
    ghsaAdvisories: SAMPLE_GHSA_ADVISORIES,
    scannedAtMs,
  });
}

describe("kernel re-scan (pure, no network)", () => {
  it("stamps the UTC scan instant and matches published components against the feed", () => {
    const record = makeSampleRecord(T1);

    expect(record.scannedAt).toBe("2026-11-25T03:17:00.000Z");
    expect(record.scannedAt).toBe(formatUtcTimestamp(T1));
    expect(record.scannedAt.endsWith("Z")).toBe(true);
    expect(record.report.status).toBe("affected");
    expect(record.report.checkedComponents).toBe(2);
    expect(record.report.advisories.map((a) => a.id)).toEqual(["OSV-2026-0042"]);
  });

  it("reports a clean scan when the feed carries no matching advisories", () => {
    const record = buildOsvRescanRecord({
      repo: "acme/widget",
      tag: "v1.2.3",
      components: parseSbom(SAMPLE_CDX17).components,
      osvAdvisories: [],
      ghsaAdvisories: [],
      scannedAtMs: T1,
    });

    expect(record.report.status).toBe("clean");
    expect(record.report.advisories).toHaveLength(0);
  });

  it("round-trips persisted records and rejects malformed storage payloads", () => {
    const record = makeSampleRecord(T1);

    expect(parseOsvRescanRecord(JSON.stringify(record))).toEqual(record);
    expect(parseOsvRescanRecord("{not-json")).toBeUndefined();
    expect(parseOsvRescanRecord(JSON.stringify({ repo: "acme/widget" }))).toBeUndefined();
    expect(
      parseOsvRescanRecord(JSON.stringify({ ...record, scannedAt: "yesterday" })),
    ).toBeUndefined();
    expect(
      parseOsvRescanRecord(
        JSON.stringify({ ...record, report: { ...record.report, status: "unknown" } }),
      ),
    ).toBeUndefined();
  });
});

describe("scheduled nightly re-scan", () => {
  it("exports a scheduled Worker handler alongside the fetch handler", () => {
    expect(typeof worker.fetch).toBe("function");
    expect(typeof worker.scheduled).toBe("function");
  });

  it("re-scans published releases against OSV and persists a timestamped result", async () => {
    const env = makeEnv();
    const { fetcher } = makeHttpFixture({
      "/repos/acme/cli/releases": () => new Response("Not Found", { status: 404 }),
    });
    const runner = createScheduledRescanRunner({ fetcher });

    const result = await runner(makeScheduledEvent(T1), env, fakeCtx);

    expect(result.scannedAt).toBe("2026-11-25T03:17:00.000Z");
    expect(result.scanned).toEqual([
      { repo: "acme/widget", tag: "v1.2.3", status: "affected", checkedComponents: 2 },
    ]);
    // Upstream failure on acme/cli is isolated and does not abort acme/widget.
    expect(result.failed).toEqual([
      { repo: "acme/cli", error: expect.stringContaining("Resource not found") },
    ]);

    const record = await createOsvRescanStore(env).load("acme/widget", "v1.2.3");
    expect(record?.scannedAt).toBe("2026-11-25T03:17:00.000Z");
    expect(record?.report.status).toBe("affected");
    expect(record?.report.advisories.map((a) => a.id)).toEqual(["OSV-2026-0042"]);
  });

  it("records a fresh UTC timestamp on every run and renders it on the release page", async () => {
    const env = makeEnv();
    const { fetcher } = makeHttpFixture();
    const runner = createScheduledRescanRunner({ fetcher });

    await runner(makeScheduledEvent(T1), env, fakeCtx);
    const second = await runner(makeScheduledEvent(T2), env, fakeCtx);
    expect(second.scannedAt).toBe("2026-11-26T03:17:00.000Z");

    const record = await createOsvRescanStore(env).load("acme/widget", "v1.2.3");
    expect(record?.scannedAt).toBe("2026-11-26T03:17:00.000Z");

    const app = createApp(env, { fetcher, nowMs: () => T2 });
    const res = await app.fetch(
      new Request("https://provenance.acme.example/packages/acme/widget/releases/v1.2.3"),
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("This release was last re-scanned at");
    expect(html).toContain("2026-11-26T03:17:00.000Z");
    expect(html).not.toContain("2026-11-25T03:17:00.000Z");
    // The live OSV status remains rendered alongside the timestamp.
    expect(html).toContain("OSV-2026-0042");
    expect(html).toContain("Affected");
  });

  it("renders the live OSV status with a declarative fallback before any scan has run", async () => {
    const { fetcher } = makeHttpFixture();
    const app = createApp(makeEnv(), { fetcher, nowMs: () => T1 });

    const res = await app.fetch(
      new Request("https://provenance.acme.example/packages/acme/widget/releases/v1.2.3"),
    );
    const html = await res.text();

    expect(html).toContain("This release has not yet been re-scanned by the nightly OSV job.");
    expect(html).toContain("OSV-2026-0042");
  });

  it("reuses the SBOM and feed payloads fetched by a scheduled run", async () => {
    const env = makeEnv();
    const { fetcher, calls } = makeHttpFixture();
    const runner = createScheduledRescanRunner({ fetcher });
    await runner(makeScheduledEvent(T1), env, fakeCtx);

    const rescannedPayloads = new Set(
      calls
        .filter((c) => c.url.includes("assets.example") || c.url.includes("feeds.example"))
        .map((c) => c.url),
    );
    expect([...rescannedPayloads].sort()).toEqual([
      "https://assets.example/widget-1.2.3.spdx.json",
      "https://feeds.example/feeds/ghsa.json",
      "https://feeds.example/feeds/osv.json",
    ]);

    const callsBeforeRender = calls.length;
    const app = createApp(env, { fetcher, nowMs: () => T1 });
    const res = await app.fetch(
      new Request("https://provenance.acme.example/packages/acme/widget/releases/v1.2.3"),
    );
    expect(res.status).toBe(200);

    // Every payload the rescan already fetched must be served from cache
    // rather than re-requested from upstream.
    const urlsDuringRender = new Set(calls.slice(callsBeforeRender).map((c) => c.url));
    for (const url of rescannedPayloads) {
      expect(urlsDuringRender.has(url)).toBe(false);
    }
  });

  it("skips releases that publish no SBOM asset without reporting a failure", async () => {
    const { fetcher } = makeHttpFixture({
      "/repos/acme/widget/releases": () =>
        Response.json([
          {
            tag_name: "v1.0.0",
            name: "v1.0.0",
            html_url: "https://github.com/acme/widget/releases/tag/v1.0.0",
            published_at: "2026-01-05T00:00:00Z",
            body: "Release v1.0.0",
            assets: [
              {
                name: "widget-1.0.0.tar.gz",
                browser_download_url: "https://assets.example/widget-1.0.0.tar.gz",
                size: 1024,
              },
            ],
          },
        ]),
    });
    const env = makeEnv({
      CATALOG_JSON: JSON.stringify([
        {
          repo: "acme/widget",
          name: "widget",
          tier: "A",
          releaseStream: "1.x",
          description: "Acme cryptographic widget",
          osvFeedUrl: "https://feeds.example/feeds/osv.json",
          ghsaFeedUrl: "https://feeds.example/feeds/ghsa.json",
        },
      ]),
    });

    const result = await createScheduledRescanRunner({ fetcher })(
      makeScheduledEvent(T1),
      env,
      fakeCtx,
    );

    expect(result.scanned).toEqual([]);
    expect(result.failed).toEqual([]);
  });

  it("throws when every tracked package fails so a broken run is not silent", async () => {
    const env = makeEnv({
      CATALOG_JSON: JSON.stringify([
        {
          repo: "acme/missing",
          name: "missing",
          tier: "A",
          releaseStream: "1.x",
          description: "Missing package",
        },
      ]),
    });
    const { fetcher } = makeHttpFixture();

    await expect(
      createScheduledRescanRunner({ fetcher })(makeScheduledEvent(T1), env, fakeCtx),
    ).rejects.toThrow(/failed for every tracked package/);
  });

  it("returns an empty result for an empty catalog without failing", async () => {
    const { fetcher } = makeHttpFixture();
    const result = await runNightlyRescan(makeEnv({ CATALOG_JSON: "[]" }), { fetcher });

    expect(result.scanned).toEqual([]);
    expect(result.failed).toEqual([]);
  });
});

describe("rescan store cache behavior", () => {
  it("persists through D1 when KV is unbound", async () => {
    const env = makeEnv({ CACHE: undefined });
    const record = makeSampleRecord(T1);

    await createOsvRescanStore(env).save(record);

    // A fresh store instance has an empty memory layer, so this load must
    // come back from D1.
    const loaded = await createOsvRescanStore(env).load("acme/widget", "v1.2.3");
    expect(loaded).toEqual(record);
  });

  it("falls back to isolate memory when no backend is bound", async () => {
    const store = createOsvRescanStore(makeEnv({ CACHE: undefined, DB: undefined }));
    const record = makeSampleRecord(T1);

    await store.save(record);

    expect(await store.load("acme/widget", "v1.2.3")).toEqual(record);
    expect(await store.load("acme/widget", "v9.9.9")).toBeUndefined();
  });

  it("throws when every bound backend rejects the write", async () => {
    const failingKv = {
      get: async () => null,
      put: async () => {
        throw new Error("KV unavailable");
      },
      delete: async () => {},
      list: async () => ({ keys: [], list_complete: true, cacheStatus: null }),
      getWithMetadata: async () => ({ value: null, metadata: null, cacheStatus: null }),
    } as unknown as KVNamespace;
    const failingD1 = {
      prepare: () => ({
        bind: () => ({
          run: async () => {
            throw new Error("D1 unavailable");
          },
        }),
      }),
    } as unknown as D1Database;
    const store = createOsvRescanStore(makeEnv({ CACHE: failingKv, DB: failingD1 }));

    await expect(store.save(makeSampleRecord(T1))).rejects.toThrow(
      "Failed to persist OSV rescan record for acme/widget@v1.2.3.",
    );
  });
});
