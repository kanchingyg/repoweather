export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  root_path TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id),
  scanned_at TEXT NOT NULL,
  lockfile_path TEXT NOT NULL,
  lockfile_version INTEGER NOT NULL,
  lockfile_sha256 TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  workspace_count INTEGER NOT NULL,
  package_count INTEGER NOT NULL,
  edge_count INTEGER NOT NULL,
  unresolved_edge_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path TEXT NOT NULL,
  name TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ecosystem TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  UNIQUE (ecosystem, name, version)
);

CREATE TABLE IF NOT EXISTS scan_packages (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  package_id INTEGER NOT NULL REFERENCES packages(id),
  lock_key TEXT NOT NULL,
  resolution TEXT NOT NULL,
  registry TEXT,
  integrity TEXT,
  direct INTEGER NOT NULL,
  os_json TEXT NOT NULL,
  cpu_json TEXT NOT NULL,
  libc_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, lock_key)
);

CREATE TABLE IF NOT EXISTS edges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  from_kind TEXT NOT NULL CHECK (from_kind IN ('workspace', 'package')),
  from_key TEXT NOT NULL,
  to_kind TEXT CHECK (to_kind IN ('workspace', 'package')),
  to_key TEXT,
  name TEXT NOT NULL,
  declared_range TEXT NOT NULL,
  dep_type TEXT NOT NULL CHECK (dep_type IN ('production', 'development', 'optional', 'peer')),
  optional INTEGER NOT NULL,
  direct INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS package_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ecosystem TEXT NOT NULL,
  name TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  found INTEGER NOT NULL,
  repository_url TEXT,
  licenses TEXT,
  latest_release_version TEXT,
  latest_release_published_at TEXT,
  first_release_published_at TEXT,
  dependent_repos_count INTEGER,
  dependent_packages_count INTEGER,
  downloads INTEGER,
  status TEXT,
  source_url TEXT NOT NULL,
  raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repositories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  full_name TEXT NOT NULL,
  UNIQUE (host, full_name)
);

CREATE TABLE IF NOT EXISTS repo_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  observed_at TEXT NOT NULL,
  found INTEGER NOT NULL,
  archived INTEGER,
  fork INTEGER,
  pushed_at TEXT,
  stargazers_count INTEGER,
  forks_count INTEGER,
  open_issues_count INTEGER,
  subscribers_count INTEGER,
  tags_count INTEGER,
  latest_tag_published_at TEXT,
  language TEXT,
  license TEXT,
  source_url TEXT NOT NULL,
  raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrichment_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  package_count INTEGER NOT NULL,
  package_found INTEGER NOT NULL,
  package_missing INTEGER NOT NULL,
  package_errors INTEGER NOT NULL,
  repo_count INTEGER NOT NULL,
  repo_found INTEGER NOT NULL,
  repo_missing INTEGER NOT NULL,
  repo_errors INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  osv_id TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  modified TEXT,
  withdrawn_at TEXT,
  summary TEXT,
  aliases_json TEXT NOT NULL,
  severity_json TEXT NOT NULL,
  source_url TEXT NOT NULL,
  raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ecosystem TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok', 'error')),
  source_url TEXT NOT NULL,
  response_json TEXT NOT NULL,
  error TEXT
);

CREATE TABLE IF NOT EXISTS vulnerability_matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id INTEGER NOT NULL REFERENCES vulnerability_queries(id) ON DELETE CASCADE,
  vulnerability_record_id INTEGER NOT NULL REFERENCES vulnerability_records(id),
  osv_id TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  source_url TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, id);
CREATE INDEX IF NOT EXISTS idx_scan_packages_package ON scan_packages(package_id);
CREATE INDEX IF NOT EXISTS idx_edges_scan ON edges(scan_id);
CREATE INDEX IF NOT EXISTS idx_package_observations_name
  ON package_observations(ecosystem, name, id);
CREATE INDEX IF NOT EXISTS idx_repo_observations_repo
  ON repo_observations(repository_id, id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_records_osv ON vulnerability_records(osv_id, id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_queries_package
  ON vulnerability_queries(ecosystem, name, version, id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_matches_query
  ON vulnerability_matches(query_id, id);
`;
