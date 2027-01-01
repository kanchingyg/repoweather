import { existsSync } from "node:fs";
import { resolve } from "node:path";
import {
  openStore,
  type ScanRecord,
  type StoredPackage,
  type VulnerabilityMatchInput,
} from "../db/store.ts";
import { HttpClient } from "../enrich/client.ts";
import { lookupPackage } from "../enrich/packages.ts";
import { lookupRepository, parseRepositoryUrl, type RepositoryRef } from "../enrich/repos.ts";
import { evaluateOsvVulnerability } from "../osv/match.ts";
import { queryBatchUrl, queryOsvBatch } from "../osv/query.ts";
import { lookupOsvVulnerability, type OsvRecordLookup } from "../osv/records.ts";
import { defaultDbPath, resolveDirectory } from "../util/paths.ts";
import { nowIso } from "../util/time.ts";

export const OSV_BATCH_SIZE = 100;

export interface EnrichOptions {
  dbPath?: string;
  cwd?: string;
  client?: HttpClient;
  now?: () => string;
}

export interface EnrichCounts {
  queried: number;
  found: number;
  missing: number;
  errors: number;
}

export interface VulnerabilityEnrichCounts {
  queried: number;
  matches: number;
  vulnerablePackages: number;
  indeterminate: number;
  errors: number;
}

export interface EnrichResult {
  scan: ScanRecord;
  dbPath: string;
  packages: EnrichCounts;
  repositories: EnrichCounts;
  vulnerabilities: VulnerabilityEnrichCounts;
  errors: string[];
}

type CachedVulnerabilityRecord =
  | { ok: true; lookup: OsvRecordLookup; recordId: number }
  | { ok: false; error: string };

export function resolveExistingDbPath(dbFlag: string | undefined, cwd: string): string {
  const dbPath = dbFlag ? resolve(cwd, dbFlag) : defaultDbPath(resolve(cwd));
  if (!existsSync(dbPath)) {
    throw new Error(`No RepoWeather database at ${dbPath}. Run "repoweather scan ." first.`);
  }
  return dbPath;
}

export async function runEnrich(options: EnrichOptions = {}): Promise<EnrichResult> {
  const cwd = options.cwd ?? process.cwd();
  const dbPath = resolveExistingDbPath(options.dbPath, cwd);
  const store = openStore(dbPath);
  const client = options.client ?? new HttpClient();
  const now = options.now ?? nowIso;
  const startedAt = now();
  const errors: string[] = [];

  try {
    const root = resolveDirectory(cwd);
    const scan = store.getLatestScanForRoot(root) ?? store.getLatestScan();
    if (!scan) throw new Error('No scans found. Run "repoweather scan ." first.');

    const scannedPackages = store.getPackages(scan.id);
    const uniquePackages = new Map<string, { ecosystem: string; name: string }>();
    for (const pkg of scannedPackages) {
      uniquePackages.set(`${pkg.ecosystem}:${pkg.name}`, {
        ecosystem: pkg.ecosystem,
        name: pkg.name,
      });
    }

    const packages: EnrichCounts = { queried: 0, found: 0, missing: 0, errors: 0 };
    const repoRefs = new Map<string, { url: string; ref: RepositoryRef }>();

    for (const pkg of uniquePackages.values()) {
      packages.queried++;
      try {
        const lookup = await lookupPackage(client, pkg.ecosystem, pkg.name);
        store.insertPackageObservation({ ...lookup.observation, observedAt: now() });
        if (lookup.found) {
          packages.found++;
          const repositoryUrl = lookup.observation.repositoryUrl;
          if (repositoryUrl) {
            const ref = parseRepositoryUrl(repositoryUrl);
            if (ref)
              repoRefs.set(`${ref.host}/${ref.fullName}`.toLowerCase(), {
                url: repositoryUrl,
                ref,
              });
          }
        } else {
          packages.missing++;
        }
      } catch (error) {
        packages.errors++;
        errors.push(`package ${pkg.ecosystem}/${pkg.name}: ${errorMessage(error)}`);
      }
    }

    const repositories: EnrichCounts = { queried: 0, found: 0, missing: 0, errors: 0 };
    for (const { url, ref } of repoRefs.values()) {
      repositories.queried++;
      try {
        const lookup = await lookupRepository(client, url, ref);
        store.insertRepoObservation({
          ...lookup.observation,
          host: ref.host,
          fullName: ref.fullName,
          observedAt: now(),
        });
        if (lookup.found) repositories.found++;
        else repositories.missing++;
      } catch (error) {
        repositories.errors++;
        errors.push(`repository ${ref.host}/${ref.fullName}: ${errorMessage(error)}`);
      }
    }

    const vulnerabilities = await enrichVulnerabilities(
      store,
      client,
      scannedPackages,
      now,
      errors,
    );

    store.recordEnrichmentRun({
      scanId: scan.id,
      startedAt,
      finishedAt: now(),
      packageCount: packages.queried,
      packageFound: packages.found,
      packageMissing: packages.missing,
      packageErrors: packages.errors,
      repoCount: repositories.queried,
      repoFound: repositories.found,
      repoMissing: repositories.missing,
      repoErrors: repositories.errors,
    });

    return { scan, dbPath, packages, repositories, vulnerabilities, errors };
  } finally {
    store.close();
  }
}

async function enrichVulnerabilities(
  store: ReturnType<typeof openStore>,
  client: HttpClient,
  packages: StoredPackage[],
  now: () => string,
  errors: string[],
): Promise<VulnerabilityEnrichCounts> {
  const counts: VulnerabilityEnrichCounts = {
    queried: 0,
    matches: 0,
    vulnerablePackages: 0,
    indeterminate: 0,
    errors: 0,
  };
  const uniqueVersions = new Map<string, { ecosystem: string; name: string; version: string }>();
  for (const pkg of packages) {
    uniqueVersions.set(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`, {
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
    });
  }
  const queries = [...uniqueVersions.values()];
  counts.queried = queries.length;
  const recordCache = new Map<string, CachedVulnerabilityRecord>();

  const loadRecord = async (osvId: string): Promise<CachedVulnerabilityRecord> => {
    const cached = recordCache.get(osvId);
    if (cached) return cached;
    try {
      const lookup = await lookupOsvVulnerability(client, osvId);
      if (!lookup) {
        const entry: CachedVulnerabilityRecord = {
          ok: false,
          error: `OSV record ${osvId} not found`,
        };
        recordCache.set(osvId, entry);
        return entry;
      }
      const recordId = store.insertVulnerabilityRecord({
        osvId: lookup.record.osvId,
        observedAt: now(),
        modified: lookup.record.modified,
        withdrawnAt: lookup.record.withdrawnAt,
        summary: lookup.record.summary,
        aliases: lookup.record.aliases,
        severity: lookup.record.severity,
        sourceUrl: lookup.sourceUrl,
        rawJson: lookup.rawJson,
      });
      const entry: CachedVulnerabilityRecord = { ok: true, lookup, recordId };
      recordCache.set(osvId, entry);
      return entry;
    } catch (error) {
      const entry: CachedVulnerabilityRecord = { ok: false, error: errorMessage(error) };
      recordCache.set(osvId, entry);
      return entry;
    }
  };

  for (let offset = 0; offset < queries.length; offset += OSV_BATCH_SIZE) {
    const chunk = queries.slice(offset, offset + OSV_BATCH_SIZE);
    try {
      const results = await queryOsvBatch(client, chunk);
      for (const result of results) {
        const { query } = result;
        const observedAt = now();
        try {
          const matches: VulnerabilityMatchInput[] = [];
          for (const ref of result.vulns) {
            const cached = await loadRecord(ref.id);
            if (!cached.ok) throw new Error(`vulnerability ${ref.id}: ${cached.error}`);
            if (cached.lookup.record.withdrawnAt !== null) continue;
            const evaluation = evaluateOsvVulnerability(
              query.ecosystem,
              query.name,
              query.version,
              cached.lookup.raw,
            );
            if (evaluation.verdict === "not_vulnerable") continue;
            if (evaluation.verdict === "indeterminate") {
              counts.indeterminate++;
              continue;
            }
            matches.push({
              vulnerabilityRecordId: cached.recordId,
              osvId: ref.id,
              evidence: evaluation.evidence,
              sourceUrl: cached.lookup.sourceUrl,
            });
          }
          store.insertVulnerabilityQuery({
            ecosystem: query.ecosystem,
            name: query.name,
            version: query.version,
            observedAt,
            status: "ok",
            sourceUrl: result.sourceUrl,
            responseJson: result.rawJson,
            error: null,
            matches,
          });
          if (matches.length > 0) {
            counts.matches += matches.length;
            counts.vulnerablePackages++;
          }
        } catch (error) {
          counts.errors++;
          const message = errorMessage(error);
          errors.push(
            `vulnerability ${query.ecosystem}/${query.name}@${query.version}: ${message}`,
          );
          store.insertVulnerabilityQuery({
            ecosystem: query.ecosystem,
            name: query.name,
            version: query.version,
            observedAt,
            status: "error",
            sourceUrl: result.sourceUrl,
            responseJson: result.rawJson,
            error: message,
            matches: [],
          });
        }
      }
    } catch (error) {
      const message = errorMessage(error);
      const sourceUrl = queryBatchUrl(client);
      const observedAt = now();
      for (const query of chunk) {
        counts.errors++;
        errors.push(`vulnerability ${query.ecosystem}/${query.name}@${query.version}: ${message}`);
        store.insertVulnerabilityQuery({
          ecosystem: query.ecosystem,
          name: query.name,
          version: query.version,
          observedAt,
          status: "error",
          sourceUrl,
          responseJson: "null",
          error: message,
          matches: [],
        });
      }
    }
  }

  return counts;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function formatEnrichSummary(result: EnrichResult): string {
  const p = result.packages;
  const r = result.repositories;
  const v = result.vulnerabilities;
  const lines = [
    `Enriched scan of ${result.scan.projectName}`,
    `  packages: ${p.queried} queried, ${p.found} found, ${p.missing} missing, ${p.errors} errors`,
    `  repositories: ${r.queried} queried, ${r.found} found, ${r.missing} missing, ${r.errors} errors`,
    `  vulnerabilities: ${v.queried} package versions queried, ${v.matches} matches in ${v.vulnerablePackages} packages, ${v.indeterminate} indeterminate, ${v.errors} errors`,
  ];
  if (result.errors.length > 0) {
    lines.push(`  errors: ${result.errors.length}`);
    for (const error of result.errors.slice(0, 10)) lines.push(`    - ${error}`);
    if (result.errors.length > 10) lines.push(`    ... ${result.errors.length - 10} more`);
  }
  return lines.join("\n");
}
