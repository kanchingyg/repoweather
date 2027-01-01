import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { openStore, type ScanRecord } from "../db/store.ts";
import { HttpClient } from "../enrich/client.ts";
import { lookupPackage } from "../enrich/packages.ts";
import { lookupRepository, parseRepositoryUrl, type RepositoryRef } from "../enrich/repos.ts";
import { defaultDbPath } from "../util/paths.ts";
import { nowIso } from "../util/time.ts";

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

export interface EnrichResult {
  scan: ScanRecord;
  dbPath: string;
  packages: EnrichCounts;
  repositories: EnrichCounts;
  errors: string[];
}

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
    const scan = store.getLatestScan();
    if (!scan) throw new Error('No scans found. Run "repoweather scan ." first.');

    const uniquePackages = new Map<string, { ecosystem: string; name: string }>();
    for (const pkg of store.getPackages(scan.id)) {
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

    return { scan, dbPath, packages, repositories, errors };
  } finally {
    store.close();
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function formatEnrichSummary(result: EnrichResult): string {
  const p = result.packages;
  const r = result.repositories;
  const lines = [
    `Enriched scan of ${result.scan.projectName}`,
    `  packages: ${p.queried} queried, ${p.found} found, ${p.missing} missing, ${p.errors} errors`,
    `  repositories: ${r.queried} queried, ${r.found} found, ${r.missing} missing, ${r.errors} errors`,
  ];
  if (result.errors.length > 0) {
    lines.push(`  errors: ${result.errors.length}`);
    for (const error of result.errors.slice(0, 10)) lines.push(`    - ${error}`);
    if (result.errors.length > 10) lines.push(`    ... ${result.errors.length - 10} more`);
  }
  return lines.join("\n");
}
