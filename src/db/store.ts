import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { ParsedLockfile } from "../lockfiles/types.ts";
import { SCHEMA_SQL } from "./schema.ts";

export interface SaveScanInput {
  rootPath: string;
  projectName: string;
  ecosystem: string;
  scannedAt: string;
  lockfilePath: string;
  lockfileVersion: number;
  lockfileSha256: string;
  manifestSha256: string;
  graph: ParsedLockfile;
}

export interface ScanRecord {
  id: number;
  projectId: number;
  projectName: string;
  projectRoot: string;
  projectEcosystem: string;
  scannedAt: string;
  lockfilePath: string;
  lockfileVersion: number;
  lockfileSha256: string;
  manifestSha256: string;
  workspaceCount: number;
  packageCount: number;
  edgeCount: number;
  unresolvedEdgeCount: number;
}

export interface StoredPackage {
  lockKey: string;
  ecosystem: string;
  name: string;
  version: string;
  resolution: string;
  registry: string | null;
  integrity: string | null;
  direct: boolean;
  os: string[];
  cpu: string[];
  libc: string[];
}

export interface StoredEdge {
  fromKind: "workspace" | "package";
  fromKey: string;
  toKind: "workspace" | "package" | null;
  toKey: string | null;
  name: string;
  declaredRange: string;
  depType: "production" | "development" | "optional" | "peer";
  optional: boolean;
  direct: boolean;
}

export interface PackageObservationInput {
  ecosystem: string;
  name: string;
  observedAt: string;
  found: boolean;
  repositoryUrl: string | null;
  licenses: string | null;
  latestReleaseVersion: string | null;
  latestReleasePublishedAt: string | null;
  firstReleasePublishedAt: string | null;
  dependentReposCount: number | null;
  dependentPackagesCount: number | null;
  downloads: number | null;
  status: string | null;
  sourceUrl: string;
  rawJson: string;
}

export interface PackageObservation extends PackageObservationInput {
  id: number;
}

export interface RepoObservationInput {
  host: string;
  fullName: string;
  observedAt: string;
  found: boolean;
  archived: boolean | null;
  fork: boolean | null;
  pushedAt: string | null;
  stargazersCount: number | null;
  forksCount: number | null;
  openIssuesCount: number | null;
  subscribersCount: number | null;
  tagsCount: number | null;
  latestTagPublishedAt: string | null;
  language: string | null;
  license: string | null;
  sourceUrl: string;
  rawJson: string;
}

export interface RepoObservation extends RepoObservationInput {
  id: number;
  repositoryId: number;
}

export interface VulnerabilitySeverity {
  type: string;
  score: string;
}

export interface VulnerabilityRecordInput {
  osvId: string;
  observedAt: string;
  modified: string | null;
  withdrawnAt: string | null;
  summary: string | null;
  aliases: string[];
  severity: VulnerabilitySeverity[];
  sourceUrl: string;
  rawJson: string;
}

export interface VulnerabilityRecord extends VulnerabilityRecordInput {
  id: number;
}

export interface VulnerabilityMatchInput {
  vulnerabilityRecordId: number;
  osvId: string;
  evidence: unknown;
  sourceUrl: string;
}

export interface VulnerabilityQueryInput {
  ecosystem: string;
  name: string;
  version: string;
  observedAt: string;
  status: "ok" | "error";
  sourceUrl: string;
  responseJson: string;
  error: string | null;
  matches: VulnerabilityMatchInput[];
}

export interface VulnerabilityMatchRecord {
  id: number;
  queryId: number;
  vulnerabilityRecordId: number;
  osvId: string;
  observedAt: string;
  evidenceJson: string;
  sourceUrl: string;
  record: VulnerabilityRecord;
}

export interface VulnerabilityQueryRecord {
  id: number;
  ecosystem: string;
  name: string;
  version: string;
  observedAt: string;
  status: "ok" | "error";
  sourceUrl: string;
  responseJson: string;
  error: string | null;
  matches: VulnerabilityMatchRecord[];
}

export interface EnrichmentRunRecord {
  id: number;
  scanId: number;
  startedAt: string;
  finishedAt: string;
  packageCount: number;
  packageFound: number;
  packageMissing: number;
  packageErrors: number;
  repoCount: number;
  repoFound: number;
  repoMissing: number;
  repoErrors: number;
}

export interface EnrichmentRunInput {
  scanId: number;
  startedAt: string;
  finishedAt: string;
  packageCount: number;
  packageFound: number;
  packageMissing: number;
  packageErrors: number;
  repoCount: number;
  repoFound: number;
  repoMissing: number;
  repoErrors: number;
}

interface ProjectRow {
  id: number;
  rootPath: string;
  name: string;
  ecosystem: string;
  createdAt: string;
}

interface RawEnrichmentRunRow {
  id: number;
  scanId: number;
  startedAt: string;
  finishedAt: string;
  packageCount: number;
  packageFound: number;
  packageMissing: number;
  packageErrors: number;
  repoCount: number;
  repoFound: number;
  repoMissing: number;
  repoErrors: number;
}

interface RawScanRow {
  id: number;
  projectId: number;
  projectName: string;
  projectRoot: string;
  projectEcosystem: string;
  scannedAt: string;
  lockfilePath: string;
  lockfileVersion: number;
  lockfileSha256: string;
  manifestSha256: string;
  workspaceCount: number;
  packageCount: number;
  edgeCount: number;
  unresolvedEdgeCount: number;
}

interface RawPackageRow {
  lockKey: string;
  ecosystem: string;
  name: string;
  version: string;
  resolution: string;
  registry: string | null;
  integrity: string | null;
  direct: number;
  osJson: string;
  cpuJson: string;
  libcJson: string;
}

interface RawEdgeRow {
  fromKind: "workspace" | "package";
  fromKey: string;
  toKind: "workspace" | "package" | null;
  toKey: string | null;
  name: string;
  declaredRange: string;
  depType: "production" | "development" | "optional" | "peer";
  optional: number;
  direct: number;
}

interface RawPackageObservationRow {
  id: number;
  ecosystem: string;
  name: string;
  observedAt: string;
  found: number;
  repositoryUrl: string | null;
  licenses: string | null;
  latestReleaseVersion: string | null;
  latestReleasePublishedAt: string | null;
  firstReleasePublishedAt: string | null;
  dependentReposCount: number | null;
  dependentPackagesCount: number | null;
  downloads: number | null;
  status: string | null;
  sourceUrl: string;
  rawJson: string;
}

interface RawRepoObservationRow {
  id: number;
  repositoryId: number;
  host: string;
  fullName: string;
  observedAt: string;
  found: number;
  archived: number | null;
  fork: number | null;
  pushedAt: string | null;
  stargazersCount: number | null;
  forksCount: number | null;
  openIssuesCount: number | null;
  subscribersCount: number | null;
  tagsCount: number | null;
  latestTagPublishedAt: string | null;
  language: string | null;
  license: string | null;
  sourceUrl: string;
  rawJson: string;
}

interface RawVulnerabilityRecordRow {
  id: number;
  osvId: string;
  observedAt: string;
  modified: string | null;
  withdrawnAt: string | null;
  summary: string | null;
  aliasesJson: string;
  severityJson: string;
  sourceUrl: string;
  rawJson: string;
}

interface RawVulnerabilityQueryRow {
  id: number;
  ecosystem: string;
  name: string;
  version: string;
  observedAt: string;
  status: string;
  sourceUrl: string;
  responseJson: string;
  error: string | null;
}

interface RawVulnerabilityMatchRow {
  id: number;
  queryId: number;
  vulnerabilityRecordId: number;
  osvId: string;
  observedAt: string;
  evidenceJson: string;
  sourceUrl: string;
}

function parseJsonArray(text: string): string[] {
  try {
    const value: unknown = JSON.parse(text);
    return Array.isArray(value)
      ? value.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

function parseSeverityEntries(text: string): VulnerabilitySeverity[] {
  try {
    const value: unknown = JSON.parse(text);
    if (!Array.isArray(value)) return [];
    const entries: VulnerabilitySeverity[] = [];
    for (const item of value) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
      const candidate = item as Record<string, unknown>;
      if (typeof candidate.type === "string" && typeof candidate.score === "string") {
        entries.push({ type: candidate.type, score: candidate.score });
      }
    }
    return entries;
  } catch {
    return [];
  }
}

function mapVulnerabilityRecord(row: RawVulnerabilityRecordRow): VulnerabilityRecord {
  return {
    id: row.id,
    osvId: row.osvId,
    observedAt: row.observedAt,
    modified: row.modified,
    withdrawnAt: row.withdrawnAt,
    summary: row.summary,
    aliases: parseJsonArray(row.aliasesJson),
    severity: parseSeverityEntries(row.severityJson),
    sourceUrl: row.sourceUrl,
    rawJson: row.rawJson,
  };
}

function nullableBool(value: number | null): boolean | null {
  return value === null ? null : value === 1;
}

const SCAN_SELECT = `
  SELECT
    s.id AS id,
    s.project_id AS projectId,
    p.name AS projectName,
    p.root_path AS projectRoot,
    p.ecosystem AS projectEcosystem,
    s.scanned_at AS scannedAt,
    s.lockfile_path AS lockfilePath,
    s.lockfile_version AS lockfileVersion,
    s.lockfile_sha256 AS lockfileSha256,
    s.manifest_sha256 AS manifestSha256,
    s.workspace_count AS workspaceCount,
    s.package_count AS packageCount,
    s.edge_count AS edgeCount,
    s.unresolved_edge_count AS unresolvedEdgeCount
  FROM scans s
  JOIN projects p ON p.id = s.project_id
`;

export class Store {
  constructor(readonly db: Database) {}

  close(): void {
    this.db.close();
  }

  saveScan(input: SaveScanInput): ScanRecord {
    const insertProject = this.db.query<ProjectRow, [string, string, string, string]>(`
      INSERT INTO projects (root_path, name, ecosystem, created_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(root_path) DO UPDATE SET name = excluded.name, ecosystem = excluded.ecosystem
      RETURNING id, root_path AS rootPath, name, ecosystem, created_at AS createdAt
    `);
    const insertScan = this.db.query<
      { id: number },
      [number, string, string, number, string, string, number, number, number, number]
    >(`
      INSERT INTO scans (
        project_id, scanned_at, lockfile_path, lockfile_version, lockfile_sha256,
        manifest_sha256, workspace_count, package_count, edge_count, unresolved_edge_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      RETURNING id
    `);
    const insertWorkspace = this.db.query<{ id: number }, [number, string, string]>(`
      INSERT INTO workspaces (scan_id, path, name) VALUES (?, ?, ?) RETURNING id
    `);
    const insertPackage = this.db.query<{ id: number }, [string, string, string]>(`
      INSERT INTO packages (ecosystem, name, version) VALUES (?, ?, ?)
      ON CONFLICT(ecosystem, name, version) DO UPDATE SET name = excluded.name
      RETURNING id
    `);
    const insertScanPackage = this.db.query<
      void,
      [number, number, string, string, string | null, string | null, number, string, string, string]
    >(`
      INSERT INTO scan_packages (
        scan_id, package_id, lock_key, resolution, registry, integrity, direct,
        os_json, cpu_json, libc_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertEdge = this.db.query<
      void,
      [number, string, string, string | null, string | null, string, string, string, number, number]
    >(`
      INSERT INTO edges (
        scan_id, from_kind, from_key, to_kind, to_key, name, declared_range,
        dep_type, optional, direct
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const run = this.db.transaction((): number => {
      const project = insertProject.get(
        input.rootPath,
        input.projectName,
        input.ecosystem,
        input.scannedAt,
      );
      if (!project) throw new Error("Failed to upsert project");
      const unresolved = input.graph.edges.filter((edge) => edge.to === null).length;
      const scan = insertScan.get(
        project.id,
        input.scannedAt,
        input.lockfilePath,
        input.lockfileVersion,
        input.lockfileSha256,
        input.manifestSha256,
        input.graph.workspaces.length,
        input.graph.packages.length,
        input.graph.edges.length,
        unresolved,
      );
      if (!scan) throw new Error("Failed to insert scan");

      for (const workspace of input.graph.workspaces) {
        const workspaceRow = insertWorkspace.get(scan.id, workspace.path, workspace.name);
        if (!workspaceRow) throw new Error(`Failed to insert workspace ${workspace.path}`);
      }

      const directKeys = new Set(
        input.graph.edges
          .filter((edge) => edge.direct && edge.to?.kind === "package")
          .map((edge) => edge.to?.key),
      );

      for (const pkg of input.graph.packages) {
        const packageRow = insertPackage.get(pkg.ecosystem, pkg.name, pkg.version);
        if (!packageRow) throw new Error(`Failed to upsert package ${pkg.name}`);
        insertScanPackage.run(
          scan.id,
          packageRow.id,
          pkg.lockKey,
          pkg.resolution,
          pkg.registry,
          pkg.integrity,
          directKeys.has(pkg.lockKey) ? 1 : 0,
          JSON.stringify(pkg.os),
          JSON.stringify(pkg.cpu),
          JSON.stringify(pkg.libc),
        );
      }

      for (const edge of input.graph.edges) {
        insertEdge.run(
          scan.id,
          edge.from.kind,
          edge.from.key,
          edge.to?.kind ?? null,
          edge.to?.key ?? null,
          edge.name,
          edge.range,
          edge.type,
          edge.optional ? 1 : 0,
          edge.direct ? 1 : 0,
        );
      }

      return scan.id;
    });

    const scanId = run.immediate();
    const record = this.getScan(scanId);
    if (!record) throw new Error("Saved scan could not be read back");
    return record;
  }

  getScan(scanId: number): ScanRecord | null {
    return this.db.query<RawScanRow, [number]>(`${SCAN_SELECT} WHERE s.id = ?`).get(scanId);
  }

  getLatestScan(): ScanRecord | null {
    return this.db.query<RawScanRow, []>(`${SCAN_SELECT} ORDER BY s.id DESC LIMIT 1`).get();
  }

  getLatestScanForRoot(rootPath: string): ScanRecord | null {
    const project = this.db
      .query<ProjectRow, [string]>(`
        SELECT id, root_path AS rootPath, name, ecosystem, created_at AS createdAt
        FROM projects
        WHERE root_path = ?
      `)
      .get(rootPath);
    if (!project) return null;
    return this.getLatestScanForProject(project.id);
  }

  getLatestScanForProject(projectId: number): ScanRecord | null {
    return this.db
      .query<RawScanRow, [number]>(
        `${SCAN_SELECT} WHERE s.project_id = ? ORDER BY s.id DESC LIMIT 1`,
      )
      .get(projectId);
  }

  getPreviousScan(projectId: number, beforeScanId: number): ScanRecord | null {
    return this.db
      .query<RawScanRow, [number, number]>(
        `${SCAN_SELECT} WHERE s.project_id = ? AND s.id < ? ORDER BY s.id DESC LIMIT 1`,
      )
      .get(projectId, beforeScanId);
  }

  getPackages(scanId: number): StoredPackage[] {
    const rows = this.db
      .query<RawPackageRow, [number]>(`
        SELECT
          sp.lock_key AS lockKey,
          p.ecosystem AS ecosystem,
          p.name AS name,
          p.version AS version,
          sp.resolution AS resolution,
          sp.registry AS registry,
          sp.integrity AS integrity,
          sp.direct AS direct,
          sp.os_json AS osJson,
          sp.cpu_json AS cpuJson,
          sp.libc_json AS libcJson
        FROM scan_packages sp
        JOIN packages p ON p.id = sp.package_id
        WHERE sp.scan_id = ?
        ORDER BY p.name, p.version, sp.lock_key
      `)
      .all(scanId);
    return rows.map((row) => ({
      lockKey: row.lockKey,
      ecosystem: row.ecosystem,
      name: row.name,
      version: row.version,
      resolution: row.resolution,
      registry: row.registry,
      integrity: row.integrity,
      direct: row.direct === 1,
      os: parseJsonArray(row.osJson),
      cpu: parseJsonArray(row.cpuJson),
      libc: parseJsonArray(row.libcJson),
    }));
  }

  getEdges(scanId: number): StoredEdge[] {
    const rows = this.db
      .query<RawEdgeRow, [number]>(`
        SELECT
          from_kind AS fromKind,
          from_key AS fromKey,
          to_kind AS toKind,
          to_key AS toKey,
          name AS name,
          declared_range AS declaredRange,
          dep_type AS depType,
          optional AS optional,
          direct AS direct
        FROM edges
        WHERE scan_id = ?
        ORDER BY id
      `)
      .all(scanId);
    return rows.map((row) => ({
      ...row,
      optional: row.optional === 1,
      direct: row.direct === 1,
    }));
  }

  insertPackageObservation(input: PackageObservationInput): number {
    const row = this.db
      .query<
        { id: number },
        [
          string,
          string,
          string,
          number,
          string | null,
          string | null,
          string | null,
          string | null,
          string | null,
          number | null,
          number | null,
          number | null,
          string | null,
          string,
          string,
        ]
      >(`
        INSERT INTO package_observations (
          ecosystem, name, observed_at, found, repository_url, licenses,
          latest_release_version, latest_release_published_at, first_release_published_at,
          dependent_repos_count, dependent_packages_count, downloads, status, source_url, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id
      `)
      .get(
        input.ecosystem,
        input.name,
        input.observedAt,
        input.found ? 1 : 0,
        input.repositoryUrl,
        input.licenses,
        input.latestReleaseVersion,
        input.latestReleasePublishedAt,
        input.firstReleasePublishedAt,
        input.dependentReposCount,
        input.dependentPackagesCount,
        input.downloads,
        input.status,
        input.sourceUrl,
        input.rawJson,
      );
    if (!row) throw new Error("Failed to insert package observation");
    return row.id;
  }

  getLatestPackageObservation(ecosystem: string, name: string): PackageObservation | null {
    const row = this.db
      .query<RawPackageObservationRow, [string, string]>(`
        SELECT
          id, ecosystem, name, observed_at AS observedAt, found,
          repository_url AS repositoryUrl, licenses,
          latest_release_version AS latestReleaseVersion,
          latest_release_published_at AS latestReleasePublishedAt,
          first_release_published_at AS firstReleasePublishedAt,
          dependent_repos_count AS dependentReposCount,
          dependent_packages_count AS dependentPackagesCount,
          downloads, status, source_url AS sourceUrl, raw_json AS rawJson
        FROM package_observations
        WHERE ecosystem = ? AND name = ?
        ORDER BY id DESC
        LIMIT 1
      `)
      .get(ecosystem, name);
    if (!row) return null;
    return { ...row, found: row.found === 1 };
  }

  insertRepoObservation(input: RepoObservationInput): number {
    const insertRepository = this.db.query<{ id: number }, [string, string]>(`
      INSERT INTO repositories (host, full_name) VALUES (?, ?)
      ON CONFLICT(host, full_name) DO UPDATE SET full_name = excluded.full_name
      RETURNING id
    `);
    const insertObservation = this.db.query<
      { id: number },
      [
        number,
        string,
        number,
        number | null,
        number | null,
        string | null,
        number | null,
        number | null,
        number | null,
        number | null,
        number | null,
        string | null,
        string | null,
        string | null,
        string,
        string,
      ]
    >(`
      INSERT INTO repo_observations (
        repository_id, observed_at, found, archived, fork, pushed_at,
        stargazers_count, forks_count, open_issues_count, subscribers_count, tags_count,
        latest_tag_published_at, language, license, source_url, raw_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      RETURNING id
    `);

    const run = this.db.transaction((): number => {
      const repository = insertRepository.get(input.host, input.fullName);
      if (!repository) throw new Error("Failed to upsert repository");
      const observation = insertObservation.get(
        repository.id,
        input.observedAt,
        input.found ? 1 : 0,
        input.archived === null ? null : input.archived ? 1 : 0,
        input.fork === null ? null : input.fork ? 1 : 0,
        input.pushedAt,
        input.stargazersCount,
        input.forksCount,
        input.openIssuesCount,
        input.subscribersCount,
        input.tagsCount,
        input.latestTagPublishedAt,
        input.language,
        input.license,
        input.sourceUrl,
        input.rawJson,
      );
      if (!observation) throw new Error("Failed to insert repository observation");
      return observation.id;
    });

    return run.immediate();
  }

  getLatestRepoObservation(host: string, fullName: string): RepoObservation | null {
    const row = this.db
      .query<RawRepoObservationRow, [string, string]>(`
        SELECT
          ro.id AS id,
          ro.repository_id AS repositoryId,
          r.host AS host,
          r.full_name AS fullName,
          ro.observed_at AS observedAt,
          ro.found AS found,
          ro.archived AS archived,
          ro.fork AS fork,
          ro.pushed_at AS pushedAt,
          ro.stargazers_count AS stargazersCount,
          ro.forks_count AS forksCount,
          ro.open_issues_count AS openIssuesCount,
          ro.subscribers_count AS subscribersCount,
          ro.tags_count AS tagsCount,
          ro.latest_tag_published_at AS latestTagPublishedAt,
          ro.language AS language,
          ro.license AS license,
          ro.source_url AS sourceUrl,
          ro.raw_json AS rawJson
        FROM repo_observations ro
        JOIN repositories r ON r.id = ro.repository_id
        WHERE r.host = ? AND r.full_name = ?
        ORDER BY ro.id DESC
        LIMIT 1
      `)
      .get(host, fullName);
    if (!row) return null;
    return {
      ...row,
      found: row.found === 1,
      archived: nullableBool(row.archived),
      fork: nullableBool(row.fork),
    };
  }

  insertVulnerabilityRecord(input: VulnerabilityRecordInput): number {
    const row = this.db
      .query<
        { id: number },
        [
          string,
          string,
          string | null,
          string | null,
          string | null,
          string,
          string,
          string,
          string,
        ]
      >(`
        INSERT INTO vulnerability_records (
          osv_id, observed_at, modified, withdrawn_at, summary,
          aliases_json, severity_json, source_url, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id
      `)
      .get(
        input.osvId,
        input.observedAt,
        input.modified,
        input.withdrawnAt,
        input.summary,
        JSON.stringify(input.aliases),
        JSON.stringify(input.severity),
        input.sourceUrl,
        input.rawJson,
      );
    if (!row) throw new Error("Failed to insert vulnerability record");
    return row.id;
  }

  insertVulnerabilityQuery(input: VulnerabilityQueryInput): number {
    const insertQuery = this.db.query<
      { id: number },
      [string, string, string, string, string, string, string, string | null]
    >(`
      INSERT INTO vulnerability_queries (
        ecosystem, name, version, observed_at, status, source_url, response_json, error
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      RETURNING id
    `);
    const insertMatch = this.db.query<void, [number, number, string, string, string, string]>(`
      INSERT INTO vulnerability_matches (
        query_id, vulnerability_record_id, osv_id, observed_at, evidence_json, source_url
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);

    const run = this.db.transaction((): number => {
      const query = insertQuery.get(
        input.ecosystem,
        input.name,
        input.version,
        input.observedAt,
        input.status,
        input.sourceUrl,
        input.responseJson,
        input.error,
      );
      if (!query) throw new Error("Failed to insert vulnerability query");
      for (const match of input.matches) {
        insertMatch.run(
          query.id,
          match.vulnerabilityRecordId,
          match.osvId,
          input.observedAt,
          JSON.stringify(match.evidence ?? null),
          match.sourceUrl,
        );
      }
      return query.id;
    });

    return run.immediate();
  }

  getVulnerabilityRecord(id: number): VulnerabilityRecord | null {
    const row = this.db
      .query<RawVulnerabilityRecordRow, [number]>(`
        SELECT
          id,
          osv_id AS osvId,
          observed_at AS observedAt,
          modified,
          withdrawn_at AS withdrawnAt,
          summary,
          aliases_json AS aliasesJson,
          severity_json AS severityJson,
          source_url AS sourceUrl,
          raw_json AS rawJson
        FROM vulnerability_records
        WHERE id = ?
      `)
      .get(id);
    return row ? mapVulnerabilityRecord(row) : null;
  }

  getLatestVulnerabilityQuery(
    ecosystem: string,
    name: string,
    version: string,
  ): VulnerabilityQueryRecord | null {
    const row = this.db
      .query<RawVulnerabilityQueryRow, [string, string, string]>(`
        SELECT
          id,
          ecosystem,
          name,
          version,
          observed_at AS observedAt,
          status,
          source_url AS sourceUrl,
          response_json AS responseJson,
          error
        FROM vulnerability_queries
        WHERE ecosystem = ? AND name = ? AND version = ?
        ORDER BY id DESC
        LIMIT 1
      `)
      .get(ecosystem, name, version);
    if (!row) return null;

    const matchRows = this.db
      .query<RawVulnerabilityMatchRow, [number]>(`
        SELECT
          id,
          query_id AS queryId,
          vulnerability_record_id AS vulnerabilityRecordId,
          osv_id AS osvId,
          observed_at AS observedAt,
          evidence_json AS evidenceJson,
          source_url AS sourceUrl
        FROM vulnerability_matches
        WHERE query_id = ?
        ORDER BY id
      `)
      .all(row.id);

    const matches: VulnerabilityMatchRecord[] = [];
    for (const match of matchRows) {
      const record = this.getVulnerabilityRecord(match.vulnerabilityRecordId);
      if (record) matches.push({ ...match, record });
    }

    return {
      ...row,
      status: row.status === "error" ? "error" : "ok",
      matches,
    };
  }

  getEnrichmentRuns(): EnrichmentRunRecord[] {
    const rows = this.db
      .query<RawEnrichmentRunRow, []>(`
        SELECT
          id,
          scan_id AS scanId,
          started_at AS startedAt,
          finished_at AS finishedAt,
          package_count AS packageCount,
          package_found AS packageFound,
          package_missing AS packageMissing,
          package_errors AS packageErrors,
          repo_count AS repoCount,
          repo_found AS repoFound,
          repo_missing AS repoMissing,
          repo_errors AS repoErrors
        FROM enrichment_runs
        ORDER BY id
      `)
      .all();
    return rows.map((row) => ({ ...row }));
  }

  recordEnrichmentRun(input: EnrichmentRunInput): void {
    this.db
      .query<
        void,
        [number, string, string, number, number, number, number, number, number, number, number]
      >(`
        INSERT INTO enrichment_runs (
          scan_id, started_at, finished_at, package_count, package_found, package_missing,
          package_errors, repo_count, repo_found, repo_missing, repo_errors
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        input.scanId,
        input.startedAt,
        input.finishedAt,
        input.packageCount,
        input.packageFound,
        input.packageMissing,
        input.packageErrors,
        input.repoCount,
        input.repoFound,
        input.repoMissing,
        input.repoErrors,
      );
  }
}

export function openStore(dbPath: string): Store {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new Database(dbPath, { create: true });
  db.exec("PRAGMA foreign_keys = ON");
  if (dbPath !== ":memory:") db.exec("PRAGMA journal_mode = WAL");
  db.exec(SCHEMA_SQL);
  return new Store(db);
}
