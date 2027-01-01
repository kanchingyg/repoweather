import { existsSync } from "node:fs";
import { join } from "node:path";
import { bunLockAdapter } from "./bun.ts";
import { type LockfileAdapter, LockfileError, type ParsedLockfile } from "./types.ts";

export const lockfileAdapters: LockfileAdapter[] = [bunLockAdapter];

const UNSUPPORTED_LOCKFILES = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
];

export function detectLockfile(root: string): LockfileAdapter {
  for (const adapter of lockfileAdapters) {
    if (existsSync(join(root, adapter.lockfile))) return adapter;
  }
  const found = UNSUPPORTED_LOCKFILES.filter((name) => existsSync(join(root, name)));
  if (found.length > 0) {
    throw new LockfileError(
      `Unsupported lockfile: ${found.join(", ")}. RepoWeather currently supports bun.lock.`,
    );
  }
  throw new LockfileError(`No lockfile found in ${root}. Expected bun.lock.`);
}

export async function parseProjectLockfile(
  root: string,
): Promise<{ adapter: LockfileAdapter; graph: ParsedLockfile; lockfilePath: string }> {
  const adapter = detectLockfile(root);
  const lockfilePath = join(root, adapter.lockfile);
  const graph = await adapter.parse(root, lockfilePath);
  return { adapter, graph, lockfilePath };
}
