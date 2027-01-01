import { existsSync } from "node:fs";
import { join } from "node:path";
import { bunLockAdapter, parseBunLock } from "./bun.ts";
import { npmLockAdapter, parseNpmLock } from "./npm.ts";
import { type LockfileAdapter, LockfileError, type ParsedLockfile } from "./types.ts";

export const lockfileAdapters: LockfileAdapter[] = [bunLockAdapter, npmLockAdapter];

const UNSUPPORTED_LOCKFILES = ["npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"];

export function detectLockfile(root: string): LockfileAdapter {
  for (const adapter of lockfileAdapters) {
    if (existsSync(join(root, adapter.lockfile))) return adapter;
  }
  const found = UNSUPPORTED_LOCKFILES.filter((name) => existsSync(join(root, name)));
  if (found.length > 0) {
    throw new LockfileError(
      `Unsupported lockfile: ${found.join(", ")}. RepoWeather currently supports bun.lock and package-lock.json.`,
    );
  }
  throw new LockfileError(`No lockfile found in ${root}. Expected bun.lock or package-lock.json.`);
}

export async function parseProjectLockfile(
  root: string,
  options: { lockfileText?: string } = {},
): Promise<{ adapter: LockfileAdapter; graph: ParsedLockfile; lockfilePath: string }> {
  const adapter = detectLockfile(root);
  const lockfilePath = join(root, adapter.lockfile);
  if (options.lockfileText !== undefined) {
    const graph =
      adapter === bunLockAdapter
        ? parseBunLock(options.lockfileText, lockfilePath)
        : parseNpmLock(options.lockfileText, lockfilePath);
    return { adapter, graph, lockfilePath };
  }
  const graph = await adapter.parse(root, lockfilePath);
  return { adapter, graph, lockfilePath };
}
