import { openStore } from "../db/store.ts";
import { buildReport, type ReportModel } from "../report/build.ts";
import { resolveDirectory } from "../util/paths.ts";
import { resolveExistingDbPath } from "./enrich.ts";

export interface ReportOptions {
  dbPath?: string;
  cwd?: string;
  now?: Date;
}

export async function runReport(options: ReportOptions = {}): Promise<ReportModel> {
  const cwd = options.cwd ?? process.cwd();
  const dbPath = resolveExistingDbPath(options.dbPath, cwd);
  const store = openStore(dbPath);
  try {
    return buildReport(store, options.now ?? new Date(), undefined, resolveDirectory(cwd));
  } finally {
    store.close();
  }
}
