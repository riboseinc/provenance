import { Hono } from "hono";
import { createEphemeralCache, createOsvRescanStore } from "./cache";
import { loadConfig, type AppConfig } from "./config";
import type { Env } from "./env";
import { fetchVulnerabilityFeeds } from "./feeds";
import {
  fetchAssetText,
  fetchMergedPrAttributions,
  fetchReleaseByTag,
  fetchReleasesList,
  UpstreamError,
  type FetchLike,
  type GitHubRelease,
} from "./github";
import {
  buildAttestationVerification,
  buildChannelRegistry,
  buildOsvRescanRecord,
  evaluateLifecycle,
  evaluateSupportWindow,
  extractPublicAttributions,
  formatUtcTimestamp,
  matchVulnerabilities,
  parseLifecycleDocument,
  parseOpenVex,
  parseSbom,
} from "./kernel";
import type { SbomComponent, SbomDocument, SupportWindowEvaluation, TrackedPackage } from "./kernel/types";
import { renderCatalogPage } from "./views/catalog";
import { renderErrorPage } from "./views/error";
import { renderPackageReleasesPage } from "./views/package";
import { renderPolicyPage } from "./views/policy";
import { renderReleasePage, type ReleaseViewModel } from "./views/release";

export type AppDeps = {
  fetcher?: FetchLike;
  nowMs?: () => number;
};

const REPO_SEGMENT_PATTERN = /^[A-Za-z0-9_.-]+$/;

function validateRepoParam(owner: string, repo: string): string {
  if (!REPO_SEGMENT_PATTERN.test(owner) || !REPO_SEGMENT_PATTERN.test(repo)) {
    throw new UpstreamError(400, "Invalid repository identifier.");
  }
  return `${owner}/${repo}`;
}

async function buildReleaseViewModel(params: {
  repo: string;
  tag: string;
  config: AppConfig;
  env: Env;
  fetcher: FetchLike;
  nowMs: () => number;
}): Promise<ReleaseViewModel> {
  const cache = createEphemeralCache(params.env, params.nowMs);
  const release = await fetchReleaseByTag({
    repo: params.repo,
    tag: params.tag,
    config: params.config,
    cache,
    fetcher: params.fetcher,
  });

  const spdxAssets = release.assets.filter((a) => a.name.endsWith(".spdx.json"));
  const cdxAssets = release.assets.filter((a) => a.name.endsWith(".cdx.json"));
  const lifecycleAsset = release.assets.find((a) => a.name === "lifecycle.json");
  const noticeAsset = release.assets.find((a) => a.name === "NOTICE");
  const openvexAsset = release.assets.find((a) => a.name === "openvex.json");

  const [sbomPayloads, lifecycleRaw, noticeText, prRecords, openvexRaw] = await Promise.all([
    Promise.all(
      [...spdxAssets, ...cdxAssets].map((a) =>
        fetchAssetText({
          assetUrl: a.browser_download_url,
          config: params.config,
          cache,
          fetcher: params.fetcher,
        }),
      ),
    ),
    lifecycleAsset
      ? fetchAssetText({
          assetUrl: lifecycleAsset.browser_download_url,
          config: params.config,
          cache,
          fetcher: params.fetcher,
        })
      : Promise.resolve(undefined),
    noticeAsset
      ? fetchAssetText({
          assetUrl: noticeAsset.browser_download_url,
          config: params.config,
          cache,
          fetcher: params.fetcher,
        })
      : Promise.resolve(undefined),
    fetchMergedPrAttributions({
      repo: params.repo,
      config: params.config,
      cache,
      fetcher: params.fetcher,
    }),
    openvexAsset
      ? fetchAssetText({
          assetUrl: openvexAsset.browser_download_url,
          config: params.config,
          cache,
          fetcher: params.fetcher,
        })
      : Promise.resolve(undefined),
  ]);

  const sboms: SbomDocument[] = [];
  for (const raw of sbomPayloads) {
    try {
      sboms.push(parseSbom(raw));
    } catch (err) {
      throw new UpstreamError(502, `Invalid SBOM asset: ${(err as Error).message}`);
    }
  }

  let lifecycle;
  let attestation;
  if (lifecycleRaw) {
    try {
      const parsedLifecycle = parseLifecycleDocument(lifecycleRaw);
      lifecycle = evaluateLifecycle(parsedLifecycle, { nowMs: params.nowMs() });
      const artifactNames = release.assets
        .filter(
          (a) =>
            !a.name.endsWith(".spdx.json") &&
            !a.name.endsWith(".cdx.json") &&
            a.name !== "lifecycle.json" &&
            a.name !== "NOTICE" &&
            a.name !== "openvex.json" &&
            a.name !== "SHA256SUMS.txt",
        )
        .map((a) => a.name);
      attestation = buildAttestationVerification({
        repository: parsedLifecycle.repository,
        releaseTag: parsedLifecycle.releaseTag,
        status: parsedLifecycle.attestation.status,
        artifactNames,
      });
    } catch (err) {
      throw new UpstreamError(502, `Invalid lifecycle.json asset: ${(err as Error).message}`);
    }
  }

  let openvex;
  if (openvexRaw) {
    try {
      openvex = parseOpenVex(openvexRaw);
    } catch (err) {
      throw new UpstreamError(502, `Invalid openvex.json asset: ${(err as Error).message}`);
    }
  }

  // The structured SBOM property is the preferred source for the support window;
  // lifecycle.json remains the fallback for releases that predate the property.
  const sbomSupportUntil = sboms
    .map((s) => s.metadata.supportUntil)
    .find((v): v is string => Boolean(v));
  let supportWindow: SupportWindowEvaluation | undefined;
  if (sbomSupportUntil) {
    try {
      supportWindow = evaluateSupportWindow(sbomSupportUntil, {
        nowMs: params.nowMs(),
        source: "sbom-property",
      });
    } catch (err) {
      throw new UpstreamError(502, `Invalid support window in SBOM: ${(err as Error).message}`);
    }
  } else if (lifecycle) {
    supportWindow = evaluateSupportWindow(lifecycle.supportUntil, {
      nowMs: params.nowMs(),
      source: "lifecycle.json",
    });
  }

  const allComponents = [
    ...new Map(
      sboms
        .flatMap((s) => s.components)
        .map((c) => [c.purl ?? `${c.name}@${c.version}`, c] as const),
    ).values(),
  ];
  const trackedPkg = params.config.catalog.find((p) => p.repo === params.repo);
  const feeds = await fetchVulnerabilityFeeds({
    pkg: trackedPkg,
    components: allComponents,
    config: params.config,
    cache,
    fetcher: params.fetcher,
  });

  const vulnerabilities = matchVulnerabilities({
    components: allComponents,
    osvAdvisories: feeds.osvAdvisories,
    ghsaAdvisories: feeds.ghsaAdvisories,
  });

  const attributions = extractPublicAttributions(prRecords);
  const rescanRecord = await createOsvRescanStore(params.env, params.nowMs).load(
    params.repo,
    params.tag,
  );

  return {
    repo: params.repo,
    tag: release.tag_name,
    release,
    lifecycle,
    supportWindow,
    sboms,
    openvex,
    noticeText,
    attestation,
    vulnerabilities,
    attributions,
    lastRescannedAt: rescanRecord?.scannedAt,
  };
}

export type NightlyRescanResult = {
  scannedAt: string;
  scanned: Array<{
    repo: string;
    tag: string;
    status: "clean" | "affected";
    checkedComponents: number;
  }>;
  failed: Array<{ repo: string; tag?: string; error: string }>;
};

/**
 * Nightly re-scan of published release artifacts against the OSV/GHSA feeds.
 *
 * For every tracked package the run re-reads its published releases, takes the
 * components from the first parseable attached SBOM, matches them against the
 * vulnerability feeds, and persists one timestamped record per release.
 * Releases without an SBOM asset, and releases whose SBOM components are
 * empty, carry nothing to scan and are skipped without failure. Failures are
 * isolated per package and per release; the run throws only when every
 * tracked package failed, so a scheduled run surfaces a fully broken scan
 * instead of reporting a quiet success.
 */
export async function runNightlyRescan(
  env: Env,
  deps?: AppDeps,
): Promise<NightlyRescanResult> {
  const config = loadConfig(env); // fails closed on malformed configuration
  const fetcher: FetchLike = deps?.fetcher ?? ((input, init) => fetch(input, init));
  const nowMs: () => number = deps?.nowMs ?? Date.now;
  const scannedAtMs = nowMs();
  const scannedAt = formatUtcTimestamp(scannedAtMs);
  const cache = createEphemeralCache(env, nowMs);
  const store = createOsvRescanStore(env, nowMs);

  const scanned: NightlyRescanResult["scanned"] = [];
  const failed: NightlyRescanResult["failed"] = [];

  const scanPackage = async (pkg: TrackedPackage): Promise<void> => {
    let releases: GitHubRelease[];
    try {
      releases = await fetchReleasesList({ repo: pkg.repo, config, cache, fetcher });
    } catch (err) {
      failed.push({ repo: pkg.repo, error: (err as Error).message });
      return;
    }

    for (const release of releases) {
      const tag = release.tag_name;
      try {
        const sbomAssets = release.assets.filter(
          (a) => a.name.endsWith(".spdx.json") || a.name.endsWith(".cdx.json"),
        );
        if (sbomAssets.length === 0) continue;

        let components: SbomComponent[] | undefined;
        let lastSbomError: string | undefined;
        for (const asset of sbomAssets) {
          try {
            const raw = await fetchAssetText({
              assetUrl: asset.browser_download_url,
              config,
              cache,
              fetcher,
            });
            components = parseSbom(raw).components;
            break;
          } catch (err) {
            lastSbomError = (err as Error).message;
          }
        }
        if (!components) {
          failed.push({
            repo: pkg.repo,
            tag,
            error: `No parseable SBOM asset was available: ${lastSbomError ?? "unknown error"}`,
          });
          continue;
        }
        if (components.length === 0) continue;

        const feeds = await fetchVulnerabilityFeeds({
          pkg,
          components,
          config,
          cache,
          fetcher,
        });
        const record = buildOsvRescanRecord({
          repo: pkg.repo,
          tag,
          components,
          osvAdvisories: feeds.osvAdvisories,
          ghsaAdvisories: feeds.ghsaAdvisories,
          scannedAtMs,
        });
        await store.save(record);
        scanned.push({
          repo: pkg.repo,
          tag,
          status: record.report.status,
          checkedComponents: record.report.checkedComponents,
        });
      } catch (err) {
        failed.push({ repo: pkg.repo, tag, error: (err as Error).message });
      }
    }
  };

  for (const pkg of config.catalog) {
    await scanPackage(pkg);
  }

  if (config.catalog.length > 0 && scanned.length === 0 && failed.length > 0) {
    throw new Error(
      `Nightly OSV re-scan failed for every tracked package: ${failed
        .map((f) => `${f.repo}${f.tag ? `@${f.tag}` : ""} (${f.error})`)
        .join("; ")}`,
    );
  }

  return { scannedAt, scanned, failed };
}

export function createApp(env: Env, deps?: AppDeps): Hono {
  const app = new Hono();
  const fetcher: FetchLike = deps?.fetcher ?? ((input, init) => fetch(input, init));
  const nowMs: () => number = deps?.nowMs ?? Date.now;

  // Fail-closed config validation middleware
  let config: AppConfig;
  try {
    config = loadConfig(env);
  } catch (err) {
    const message = (err as Error).message;
    app.all("*", (c) =>
      c.json({ error: "Configuration error", detail: message }, 500),
    );
    return app;
  }

  app.get("/healthz", (c) =>
    c.json({
      ok: true,
      instance: config.instanceName,
      host: config.instanceHost,
      trackedPackages: config.catalog.length,
      cache: {
        d1: Boolean(env.DB),
        kv: Boolean(env.CACHE),
      },
    }),
  );

  app.get("/", (c) => {
    const accept = c.req.header("accept") ?? "";
    if (accept.includes("application/json")) {
      return c.json({
        instance: config.instanceName,
        host: config.instanceHost,
        catalog: config.catalog,
      });
    }
    return c.html(renderCatalogPage(config));
  });

  app.get("/api/catalog", (c) =>
    c.json({
      instance: config.instanceName,
      host: config.instanceHost,
      catalog: config.catalog,
    }),
  );

  app.get("/api/channels", (c) =>
    c.json({
      instance: config.instanceName,
      host: config.instanceHost,
      channels: buildChannelRegistry(config.catalog),
    }),
  );

  app.get("/policy", (c) => c.html(renderPolicyPage(config)));

  app.get("/packages/:owner/:repo", async (c) => {
    const repo = validateRepoParam(c.req.param("owner"), c.req.param("repo"));
    const cache = createEphemeralCache(env, nowMs);
    const releases = await fetchReleasesList({ repo, config, cache, fetcher });
    const pkg = config.catalog.find((p) => p.repo === repo);
    return c.html(renderPackageReleasesPage({ repo, pkg, releases, config }));
  });

  app.get("/packages/:owner/:repo/releases/:tag", async (c) => {
    const repo = validateRepoParam(c.req.param("owner"), c.req.param("repo"));
    const tag = c.req.param("tag");
    const vm = await buildReleaseViewModel({
      repo,
      tag,
      config,
      env,
      fetcher,
      nowMs,
    });
    return c.html(renderReleasePage(vm, config));
  });

  app.get("/api/packages/:owner/:repo/releases/:tag", async (c) => {
    const repo = validateRepoParam(c.req.param("owner"), c.req.param("repo"));
    const tag = c.req.param("tag");
    const vm = await buildReleaseViewModel({
      repo,
      tag,
      config,
      env,
      fetcher,
      nowMs,
    });
    return c.json({
      repo: vm.repo,
      tag: vm.tag,
      lifecycle: vm.lifecycle,
      attestation: vm.attestation,
      vulnerabilities: vm.vulnerabilities,
      sboms: vm.sboms,
      attributions: vm.attributions,
    });
  });

  app.notFound((c) => {
    if (c.req.path.startsWith("/api/")) {
      return c.json({ error: "Not found" }, 404);
    }
    return c.html(
      renderErrorPage({
        status: 404,
        title: "Not Found",
        message: "The requested provenance record does not exist.",
        config,
      }),
      404,
    );
  });

  app.onError((err, c) => {
    const status = err instanceof UpstreamError ? err.status : 500;
    const title = status === 404 ? "Not Found" : status === 400 ? "Bad Request" : "Upstream Error";
    const message = err instanceof UpstreamError ? err.message : "An internal error occurred.";

    if (c.req.path.startsWith("/api/")) {
      return c.json({ error: title, detail: message }, status as 400 | 404 | 500 | 502);
    }
    return c.html(
      renderErrorPage({
        status,
        title,
        message,
        config,
      }),
      status as 400 | 404 | 500 | 502,
    );
  });

  return app;
}
