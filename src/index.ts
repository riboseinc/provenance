import { createApp, runNightlyRescan, type AppDeps, type NightlyRescanResult } from "./app";
import type { Env } from "./env";

/**
 * Build the Worker `scheduled` handler for the nightly OSV re-scan.
 * The scan instant defaults to the cron trigger's `scheduledTime`, so the
 * persisted timestamp records when the schedule actually fired. Dependencies
 * are injectable for tests; production uses `createScheduledRescanRunner()`.
 */
export function createScheduledRescanRunner(deps?: AppDeps) {
  return async (
    event: ScheduledController,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<NightlyRescanResult> => {
    const result = await runNightlyRescan(env, {
      fetcher: deps?.fetcher,
      nowMs: deps?.nowMs ?? (() => event.scheduledTime),
    });
    console.log(
      `Nightly OSV re-scan at ${result.scannedAt} scanned ${result.scanned.length} release(s) with ${result.failed.length} failure(s).`,
    );
    if (result.failed.length > 0) {
      console.warn(
        `Nightly OSV re-scan failures: ${result.failed
          .map((f) => `${f.repo}${f.tag ? `@${f.tag}` : ""}: ${f.error}`)
          .join("; ")}`,
      );
    }
    return result;
  };
}

/**
 * Thin entrypoint: bind the Cloudflare Worker environment into the Hono app
 * and expose the nightly re-scan cron. All testable logic lives in
 * src/app.ts and src/kernel/.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return createApp(env).fetch(request);
  },
  scheduled: createScheduledRescanRunner(),
};
