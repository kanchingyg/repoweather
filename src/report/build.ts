import type {
  PackageObservation,
  RepoObservation,
  ScanRecord,
  Store,
  StoredEdge,
  StoredPackage,
  VulnerabilitySeverity,
} from "../db/store.ts";
import { parseRepositoryUrl } from "../enrich/repos.ts";
import {
  describeVulnerableRange,
  type OsvRangeEvent,
  patchedVersionFromEvidence,
  type VersionMatchEvidence,
} from "../osv/match.ts";
import { osvAdvisoryUrl } from "../osv/records.ts";
import { daysSince } from "../util/time.ts";
import {
  assessPlatform,
  detectPlatform,
  type PlatformInfo,
  type PlatformStatus,
} from "./platform.ts";
import {
  type DependencyPath,
  describeUpgrade,
  findDependencyPaths,
  pathKey,
} from "./remediation.ts";

export const STALE_DAYS = 180;

export type VersionStatus = "outdated" | "current" | "ahead" | "unknown";

export type MetadataStatus =
  | "not-enriched"
  | "package-missing"
  | "repository-not-enriched"
  | "repository-missing"
  | "no-repository-url"
  | "complete";

export interface ReportUpstream {
  host: string;
  fullName: string;
  url: string | null;
  found: boolean | null;
  archived: boolean | null;
  pushedAt: string | null;
  daysSincePush: number | null;
  stargazersCount: number | null;
  forksCount: number | null;
  openIssuesCount: number | null;
  tagsCount: number | null;
  language: string | null;
  license: string | null;
}

export interface ReportPackage {
  lockKey: string;
  ecosystem: string;
  name: string;
  version: string;
  direct: boolean;
  dependencyTypes: string[];
  os: string[];
  cpu: string[];
  libc: string[];
  platformStatus: PlatformStatus;
  platformReasons: string[];
  license: string | null;
  latestVersion: string | null;
  latestReleasePublishedAt: string | null;
  versionStatus: VersionStatus;
  metadataStatus: MetadataStatus;
  upstream: ReportUpstream | null;
}

export interface PackageIdentity {
  ecosystem: string;
  name: string;
  version: string;
}

export interface VersionChange {
  ecosystem: string;
  name: string;
  from: string;
  to: string;
}

export interface ScanChanges {
  previousScanId: number;
  previousScannedAt: string;
  added: PackageIdentity[];
  removed: PackageIdentity[];
  upgraded: VersionChange[];
  downgraded: VersionChange[];
}

export interface MaintenanceFinding {
  name: string;
  version: string;
  repository: string;
  archived: boolean;
  lastPush: string | null;
  daysSincePush: number | null;
  stale: boolean;
}

export interface MissingMetadataFinding {
  name: string;
  version: string;
  issue:
    | "package-not-found"
    | "missing-license"
    | "missing-repository-url"
    | "repository-not-enriched"
    | "repository-not-found";
}

export interface UnresolvedEdgeFinding {
  fromKind: string;
  fromKey: string;
  name: string;
  range: string;
  type: string;
}

export interface VulnerabilityFinding {
  osvId: string;
  ecosystem: string;
  name: string;
  version: string;
  platformStatus: PlatformStatus;
  aliases: string[];
  summary: string | null;
  severity: VulnerabilitySeverity[];
  evidence: VersionMatchEvidence[];
  vulnerableRange: string | null;
  patchedVersion: string | null;
  latestVersion: string | null;
  latestSatisfiesPatch: boolean | null;
  paths: DependencyPath[];
  upgrade: string;
  observedAt: string;
  sourceUrl: string;
  advisoryUrl: string;
  querySourceUrl: string;
}

export interface ReportFindings {
  outdated: Array<{ name: string; version: string; latestVersion: string }>;
  vulnerabilities: VulnerabilityFinding[];
  maintenance: MaintenanceFinding[];
  missingMetadata: MissingMetadataFinding[];
  unresolvedEdges: UnresolvedEdgeFinding[];
}

export interface ReportModel {
  generatedAt: string;
  platform: PlatformInfo;
  project: { name: string; rootPath: string; ecosystem: string };
  scan: {
    id: number;
    scannedAt: string;
    lockfilePath: string;
    lockfileVersion: number;
    workspaceCount: number;
    packageCount: number;
    edgeCount: number;
    unresolvedEdgeCount: number;
  };
  counts: {
    packages: number;
    direct: number;
    transitiveOnly: number;
    outdated: number;
    outdatedNotApplicable: number;
    platformIncompatible: number;
    platformUnknown: number;
    vulnerabilities: number;
    maintenanceSignals: number;
    missingMetadata: number;
    unresolvedEdges: number;
    notEnrichedPackages: number;
  };
  packages: ReportPackage[];
  findings: ReportFindings;
  changes: ScanChanges | null;
}

function compareSemver(current: string, latest: string): number | null {
  try {
    return Bun.semver.order(current, latest);
  } catch {
    return null;
  }
}

function versionStatusFor(current: string, latest: string | null): VersionStatus {
  if (latest === null) return "unknown";
  const order = compareSemver(current, latest);
  if (order === null) return "unknown";
  if (order < 0) return "outdated";
  if (order > 0) return "ahead";
  return "current";
}

function parseEvidence(json: string): VersionMatchEvidence[] {
  try {
    const value: unknown = JSON.parse(json);
    if (!Array.isArray(value)) return [];
    const evidence: VersionMatchEvidence[] = [];
    for (const item of value) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
      const candidate = item as Record<string, unknown>;
      if (candidate.kind !== "version-list" && candidate.kind !== "range") continue;
      if (typeof candidate.explanation !== "string") continue;
      const entry: VersionMatchEvidence = {
        kind: candidate.kind,
        explanation: candidate.explanation,
      };
      if (typeof candidate.rangeType === "string") entry.rangeType = candidate.rangeType;
      if (typeof candidate.matchedVersion === "string") {
        entry.matchedVersion = candidate.matchedVersion;
      }
      if (Array.isArray(candidate.events)) {
        entry.events = candidate.events.filter(
          (event): event is OsvRangeEvent =>
            typeof event === "object" && event !== null && !Array.isArray(event),
        );
      }
      evidence.push(entry);
    }
    return evidence;
  } catch {
    return [];
  }
}

function metadataStatus(
  packageObservation: PackageObservation | null,
  repositoryObserved: RepoObservation | null,
): MetadataStatus {
  if (!packageObservation) return "not-enriched";
  if (!packageObservation.found) return "package-missing";
  if (!packageObservation.repositoryUrl) return "no-repository-url";
  if (!repositoryObserved) return "repository-not-enriched";
  if (!repositoryObserved.found) return "repository-missing";
  return "complete";
}

function packageIdentities(packages: StoredPackage[]): Map<string, PackageIdentity> {
  const map = new Map<string, PackageIdentity>();
  for (const pkg of packages) {
    map.set(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`, {
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
    });
  }
  return map;
}

function versionsByName(
  packages: PackageIdentity[],
): Map<string, { ecosystem: string; name: string; versions: string[] }> {
  const byName = new Map<string, { ecosystem: string; name: string; versions: string[] }>();
  for (const pkg of packages) {
    const key = `${pkg.ecosystem}:${pkg.name}`;
    const existing = byName.get(key);
    if (existing) existing.versions.push(pkg.version);
    else byName.set(key, { ecosystem: pkg.ecosystem, name: pkg.name, versions: [pkg.version] });
  }
  for (const entry of byName.values()) entry.versions.sort((a, b) => a.localeCompare(b));
  return byName;
}

function buildChanges(
  store: Store,
  scan: ScanRecord,
  currentPackages: StoredPackage[],
): ScanChanges | null {
  const previous = store.getPreviousScan(scan.projectId, scan.id);
  if (!previous) return null;
  const previousPackages = store.getPackages(previous.id);
  const currentMap = packageIdentities(currentPackages);
  const previousMap = packageIdentities(previousPackages);

  const added = [...currentMap.entries()]
    .filter(([key]) => !previousMap.has(key))
    .map(([, value]) => value);
  const removed = [...previousMap.entries()]
    .filter(([key]) => !currentMap.has(key))
    .map(([, value]) => value);

  const upgraded: VersionChange[] = [];
  const downgraded: VersionChange[] = [];
  const currentByName = versionsByName([...currentMap.values()]);
  const previousByName = versionsByName([...previousMap.values()]);

  for (const [key, current] of currentByName) {
    const before = previousByName.get(key);
    if (!before || current.versions.length !== 1 || before.versions.length !== 1) continue;
    const from = before.versions[0];
    const to = current.versions[0];
    if (!from || !to || from === to) continue;
    const order = compareSemver(from, to);
    if (order === null) continue;
    if (order < 0) upgraded.push({ ecosystem: current.ecosystem, name: current.name, from, to });
    else downgraded.push({ ecosystem: current.ecosystem, name: current.name, from, to });

    const fromKey = `${current.ecosystem}:${current.name}@${from}`;
    const toKey = `${current.ecosystem}:${current.name}@${to}`;
    for (let i = added.length - 1; i >= 0; i--) {
      if (`${added[i]?.ecosystem}:${added[i]?.name}@${added[i]?.version}` === toKey)
        added.splice(i, 1);
    }
    for (let i = removed.length - 1; i >= 0; i--) {
      if (`${removed[i]?.ecosystem}:${removed[i]?.name}@${removed[i]?.version}` === fromKey)
        removed.splice(i, 1);
    }
  }

  return {
    previousScanId: previous.id,
    previousScannedAt: previous.scannedAt,
    added,
    removed,
    upgraded,
    downgraded,
  };
}

function incomingDependencyTypes(edges: StoredEdge[], pkg: StoredPackage): string[] {
  const order = ["production", "development", "optional", "peer"];
  const present = new Set<string>();
  for (const edge of edges) {
    if (edge.toKind === "package" && edge.toKey === pkg.lockKey) present.add(edge.depType);
  }
  return order.filter((type) => present.has(type));
}

function unresolvedEdges(edges: StoredEdge[]): UnresolvedEdgeFinding[] {
  return edges
    .filter((edge) => edge.toKey === null)
    .map((edge) => ({
      fromKind: edge.fromKind,
      fromKey: edge.fromKey,
      name: edge.name,
      range: edge.declaredRange,
      type: edge.depType,
    }));
}

export function buildReport(
  store: Store,
  now = new Date(),
  host: PlatformInfo = detectPlatform(),
  projectRoot?: string,
): ReportModel {
  const scan = projectRoot
    ? (store.getLatestScanForRoot(projectRoot) ?? store.getLatestScan())
    : store.getLatestScan();
  if (!scan) throw new Error('No scans found. Run "repoweather scan ." first.');
  const packages = store.getPackages(scan.id);
  const edges = store.getEdges(scan.id);
  const packageObsCache = new Map<string, PackageObservation | null>();
  const repoObsCache = new Map<string, RepoObservation | null>();

  const getPackageObs = (ecosystem: string, name: string): PackageObservation | null => {
    const key = `${ecosystem}:${name}`;
    if (!packageObsCache.has(key)) {
      packageObsCache.set(key, store.getLatestPackageObservation(ecosystem, name));
    }
    return packageObsCache.get(key) ?? null;
  };

  const reportPackages: ReportPackage[] = packages.map((pkg) => {
    const pkgObservation = getPackageObs(pkg.ecosystem, pkg.name);
    let repoObservation: RepoObservation | null = null;
    let repositoryRef: ReturnType<typeof parseRepositoryUrl> = null;
    if (pkgObservation?.found && pkgObservation.repositoryUrl) {
      repositoryRef = parseRepositoryUrl(pkgObservation.repositoryUrl);
      if (repositoryRef) {
        const repoKey = `${repositoryRef.host}/${repositoryRef.fullName}`.toLowerCase();
        if (!repoObsCache.has(repoKey)) {
          repoObsCache.set(
            repoKey,
            store.getLatestRepoObservation(repositoryRef.host, repositoryRef.fullName),
          );
        }
        repoObservation = repoObsCache.get(repoKey) ?? null;
      }
    }

    const latestVersion = pkgObservation?.latestReleaseVersion ?? null;
    const versionStatus = versionStatusFor(pkg.version, latestVersion);
    const platform = assessPlatform(pkg, host);

    const upstream: ReportUpstream | null = repositoryRef
      ? {
          host: repositoryRef.host,
          fullName: repositoryRef.fullName,
          url: pkgObservation?.repositoryUrl ?? null,
          found: repoObservation?.found ?? null,
          archived: repoObservation?.archived ?? null,
          pushedAt: repoObservation?.pushedAt ?? null,
          daysSincePush: repoObservation?.pushedAt
            ? daysSince(repoObservation.pushedAt, now)
            : null,
          stargazersCount: repoObservation?.stargazersCount ?? null,
          forksCount: repoObservation?.forksCount ?? null,
          openIssuesCount: repoObservation?.openIssuesCount ?? null,
          tagsCount: repoObservation?.tagsCount ?? null,
          language: repoObservation?.language ?? null,
          license: repoObservation?.license ?? null,
        }
      : null;

    return {
      lockKey: pkg.lockKey,
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
      direct: pkg.direct,
      dependencyTypes: incomingDependencyTypes(edges, pkg),
      os: pkg.os,
      cpu: pkg.cpu,
      libc: pkg.libc,
      platformStatus: platform.status,
      platformReasons: platform.reasons,
      license: pkgObservation?.licenses ?? null,
      latestVersion,
      latestReleasePublishedAt: pkgObservation?.latestReleasePublishedAt ?? null,
      versionStatus,
      metadataStatus: metadataStatus(pkgObservation, repoObservation),
      upstream,
    };
  });

  const outdated = reportPackages
    .filter(
      (pkg): pkg is ReportPackage & { latestVersion: string } =>
        pkg.versionStatus === "outdated" &&
        pkg.platformStatus === "applicable" &&
        pkg.latestVersion !== null,
    )
    .map((pkg) => ({ name: pkg.name, version: pkg.version, latestVersion: pkg.latestVersion }));
  const outdatedNotApplicable = reportPackages.filter(
    (pkg) => pkg.versionStatus === "outdated" && pkg.platformStatus !== "applicable",
  ).length;

  const lockKeysByIdentity = new Map<string, string[]>();
  for (const pkg of reportPackages) {
    const identity = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;
    const keys = lockKeysByIdentity.get(identity);
    if (keys) keys.push(pkg.lockKey);
    else lockKeysByIdentity.set(identity, [pkg.lockKey]);
  }
  const pathsByPackage = new Map<string, DependencyPath[]>();

  const vulnerabilityFindings: VulnerabilityFinding[] = [];
  const seenVulnerabilityPackages = new Set<string>();
  for (const pkg of reportPackages) {
    const identity = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;
    if (seenVulnerabilityPackages.has(identity)) continue;
    seenVulnerabilityPackages.add(identity);
    const query = store.getLatestVulnerabilityQuery(pkg.ecosystem, pkg.name, pkg.version);
    if (query?.status !== "ok") continue;
    for (const match of query.matches) {
      if (match.record.withdrawnAt !== null) continue;
      const evidence = parseEvidence(match.evidenceJson);
      if (evidence.length === 0) continue;

      const paths: DependencyPath[] = [];
      const seenPaths = new Set<string>();
      for (const lockKey of lockKeysByIdentity.get(identity) ?? []) {
        let packagePaths = pathsByPackage.get(lockKey);
        if (!packagePaths) {
          packagePaths = findDependencyPaths(edges, packages, lockKey);
          pathsByPackage.set(lockKey, packagePaths);
        }
        for (const path of packagePaths) {
          const key = pathKey(path);
          if (seenPaths.has(key)) continue;
          seenPaths.add(key);
          paths.push(path);
        }
      }
      paths.sort((a, b) => {
        if (a.direct !== b.direct) return a.direct ? -1 : 1;
        const workspaceOrder = a.workspace.localeCompare(b.workspace);
        if (workspaceOrder !== 0) return workspaceOrder;
        return pathKey(a).localeCompare(pathKey(b));
      });

      const patchedVersion = patchedVersionFromEvidence(pkg.version, evidence);
      const { latestSatisfiesPatch, upgrade } = describeUpgrade({
        name: pkg.name,
        installedVersion: pkg.version,
        platformStatus: pkg.platformStatus,
        platformReasons: pkg.platformReasons,
        patchedVersion,
        latestVersion: pkg.latestVersion,
        paths,
      });

      vulnerabilityFindings.push({
        osvId: match.osvId,
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version: pkg.version,
        platformStatus: pkg.platformStatus,
        aliases: match.record.aliases,
        summary: match.record.summary,
        severity: match.record.severity,
        evidence,
        vulnerableRange: describeVulnerableRange(pkg.version, evidence),
        patchedVersion,
        latestVersion: pkg.latestVersion,
        latestSatisfiesPatch,
        paths,
        upgrade,
        observedAt: match.observedAt,
        sourceUrl: match.sourceUrl || match.record.sourceUrl,
        advisoryUrl: osvAdvisoryUrl(match.osvId),
        querySourceUrl: query.sourceUrl,
      });
    }
  }

  const maintenance: MaintenanceFinding[] = [];
  const missingMetadata: MissingMetadataFinding[] = [];
  for (const pkg of reportPackages) {
    if (pkg.metadataStatus === "package-missing") {
      missingMetadata.push({ name: pkg.name, version: pkg.version, issue: "package-not-found" });
    } else if (pkg.metadataStatus === "repository-not-enriched") {
      missingMetadata.push({
        name: pkg.name,
        version: pkg.version,
        issue: "repository-not-enriched",
      });
    } else if (pkg.metadataStatus === "repository-missing") {
      missingMetadata.push({ name: pkg.name, version: pkg.version, issue: "repository-not-found" });
    } else if (pkg.metadataStatus === "no-repository-url") {
      missingMetadata.push({
        name: pkg.name,
        version: pkg.version,
        issue: "missing-repository-url",
      });
    } else if (pkg.metadataStatus === "complete" && pkg.license === null) {
      missingMetadata.push({ name: pkg.name, version: pkg.version, issue: "missing-license" });
    }

    const upstream = pkg.upstream;
    if (upstream?.found && upstream.archived !== null) {
      const stale = upstream.daysSincePush !== null && upstream.daysSincePush >= STALE_DAYS;
      if (upstream.archived || stale) {
        maintenance.push({
          name: pkg.name,
          version: pkg.version,
          repository: `${upstream.host}/${upstream.fullName}`,
          archived: upstream.archived,
          lastPush: upstream.pushedAt,
          daysSincePush: upstream.daysSincePush,
          stale,
        });
      }
    }
  }

  const unresolved = unresolvedEdges(edges);
  const notEnrichedPackages = reportPackages.filter(
    (pkg) => pkg.metadataStatus === "not-enriched",
  ).length;
  const direct = reportPackages.filter((pkg) => pkg.direct).length;
  const platformIncompatible = reportPackages.filter(
    (pkg) => pkg.platformStatus === "incompatible",
  ).length;
  const platformUnknown = reportPackages.filter((pkg) => pkg.platformStatus === "unknown").length;

  return {
    generatedAt: now.toISOString(),
    platform: host,
    project: {
      name: scan.projectName,
      rootPath: scan.projectRoot,
      ecosystem: scan.projectEcosystem,
    },
    scan: {
      id: scan.id,
      scannedAt: scan.scannedAt,
      lockfilePath: scan.lockfilePath,
      lockfileVersion: scan.lockfileVersion,
      workspaceCount: scan.workspaceCount,
      packageCount: scan.packageCount,
      edgeCount: scan.edgeCount,
      unresolvedEdgeCount: scan.unresolvedEdgeCount,
    },
    counts: {
      packages: reportPackages.length,
      direct,
      transitiveOnly: reportPackages.length - direct,
      outdated: outdated.length,
      outdatedNotApplicable,
      platformIncompatible,
      platformUnknown,
      vulnerabilities: vulnerabilityFindings.length,
      maintenanceSignals: maintenance.length,
      missingMetadata: missingMetadata.length,
      unresolvedEdges: unresolved.length,
      notEnrichedPackages,
    },
    packages: reportPackages,
    findings: {
      outdated,
      vulnerabilities: vulnerabilityFindings,
      maintenance,
      missingMetadata,
      unresolvedEdges: unresolved,
    },
    changes: buildChanges(store, scan, packages),
  };
}
