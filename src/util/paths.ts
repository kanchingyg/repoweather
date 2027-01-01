import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, join, resolve } from "node:path";

export const DB_DIR = ".repoweather";
export const DB_FILE = "repoweather.db";

export function resolveDirectory(target: string, cwd = process.cwd()): string {
  const resolved = resolve(cwd, target);
  if (!existsSync(resolved)) throw new Error(`Directory not found: ${resolved}`);
  if (!statSync(resolved).isDirectory()) throw new Error(`Not a directory: ${resolved}`);
  return realpathSync(resolved);
}

export function defaultDbPath(projectRoot: string): string {
  return join(projectRoot, DB_DIR, DB_FILE);
}

export function resolveDbPath(
  dbFlag: string | undefined,
  projectRoot: string,
  cwd = process.cwd(),
): string {
  return dbFlag ? resolve(cwd, dbFlag) : defaultDbPath(projectRoot);
}

export interface PackageManifest {
  name: string;
  raw: string;
}

export function readPackageManifest(root: string): PackageManifest {
  const manifestPath = join(root, "package.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`No package.json found in ${root}`);
  }
  const raw = readFileSync(manifestPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error(
      `Invalid package.json: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid package.json: expected an object");
  }
  const name = (parsed as { name?: unknown }).name;
  return {
    name: typeof name === "string" && name.length > 0 ? name : basename(root),
    raw,
  };
}
