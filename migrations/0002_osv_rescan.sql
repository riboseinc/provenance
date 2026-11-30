-- Nightly OSV re-scan records: scan results and the UTC scan timestamp per
-- published release. GitHub Releases and the OSV/GHSA feeds remain the
-- sources of truth; every row here is disposable and rebuildable by
-- re-running the scheduled scan.

CREATE TABLE IF NOT EXISTS osv_rescan (
  release_key TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  scanned_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osv_rescan_scanned_at
  ON osv_rescan (scanned_at);
