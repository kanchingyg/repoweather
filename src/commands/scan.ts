import { readFileSync } from "node:fs";
import { relative } from "node:path";
import type { ScanRecord } from "../db/store.ts";
import { openStore } from "../db/store.ts";
import { parseProjectLockfile } from "../lockfiles/index.ts";
import { sha256 } from "../util/hash.ts";
import { readPackageManifest, resolveDbPath, resolveDirectory } from "../util/paths.ts";
import { nowIso } from "../util/time.ts";

export interface ScanOptions {
  dbPath?: string;
  cwd?: string;
  now?: string;
}

export interface ScanResult {
  scan: ScanRecord;
  dbPath: string;
  warnings: string[];
}

export async function runScan(targetPath: string, options: ScanOptions = {}): Promise<ScanResult> {
  const cwd = options.cwd ?? process.cwd();
  const projectRoot = resolveDirectory(targetPath, cwd);
  const manifest = readPackageManifest(projectRoot);
  const { graph, lockfilePath } = await parseProjectLockfile(projectRoot);
  const lockfileText = readFileSync(lockfilePath, "utf8");
  const dbPath = resolveDbPath(options.dbPath, projectRoot, cwd);
  const scannedAt = options.now ?? nowIso();

  const store = openStore(dbPath);
  try {
    const scan = store.saveScan({
      rootPath: projectRoot,
      projectName: manifest.name,
      ecosystem: graph.ecosystem,
      scannedAt,
      lockfilePath: relative(projectRoot, lockfilePath),
      lockfileVersion: graph.lockfileVersion,
      lockfileSha256: sha256(lockfileText),
      manifestSha256: sha256(manifest.raw),
      graph,
    });
    return { scan, dbPath, warnings: graph.warnings };
  } finally {
    store.close();
  }
}

export function formatScanSummary(result: ScanResult): string {
  const { scan } = result;
  const lines = [
    `Scanned ${scan.projectName} (${scan.lockfilePath} v${scan.lockfileVersion})`,
    `  packages: ${scan.packageCount}`,
    `  edges: ${scan.edgeCount}, unresolved: ${scan.unresolvedEdgeCount}`,
    `  database: ${result.dbPath}`,
  ];
  if (result.warnings.length > 0) {
    lines.push(`  warnings: ${result.warnings.length}`);
    for (const warning of result.warnings) lines.push(`    - ${warning}`);
  }
  return lines.join("\n");
}
