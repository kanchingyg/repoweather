import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { isObject, type JsonObject, stringArray, stringRecord } from "../util/json.ts";
import {
  type DependencyType,
  type GraphRef,
  type LockfileAdapter,
  type LockfileEdge,
  LockfileError,
  type LockfilePackage,
  type LockfileWorkspace,
  type ParsedLockfile,
} from "./types.ts";

const DEPENDENCY_GROUPS: Array<[string, DependencyType, boolean]> = [
  ["dependencies", "production", false],
  ["devDependencies", "development", false],
  ["optionalDependencies", "optional", true],
  ["peerDependencies", "peer", false],
];

function packageEntryName(key: string, entry: JsonObject): string | null {
  if (typeof entry.name === "string" && entry.name.length > 0) return entry.name;
  const marker = "node_modules/";
  const index = key.lastIndexOf(marker);
  if (index === -1 || index === key.length - marker.length) return null;
  return key.slice(index + marker.length);
}

function registryOf(resolved: string | null): string | null {
  if (resolved === null) return null;
  if (resolved === "registry.npmjs.org" || resolved.startsWith("https://registry.npmjs.org/")) {
    return "registry.npmjs.org";
  }
  return null;
}

function peerOptionalFlag(entry: JsonObject | null, name: string): boolean {
  if (!entry || !isObject(entry.peerDependenciesMeta)) return false;
  const meta = entry.peerDependenciesMeta[name];
  return isObject(meta) && meta.optional === true;
}

export function parseNpmLock(text: string, lockfile = "package-lock.json"): ParsedLockfile {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new LockfileError(
      `Invalid ${lockfile}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (!isObject(raw)) throw new LockfileError(`${lockfile} must contain a JSON object`);

  const version = raw.lockfileVersion;
  if (typeof version !== "number" || !Number.isInteger(version) || version < 0) {
    throw new LockfileError(`${lockfile} is missing a valid lockfileVersion`);
  }
  if (version < 2 || version > 3) {
    throw new LockfileError(
      `${lockfile} uses lockfileVersion ${version}; supported versions are 2 and 3`,
    );
  }
  if (!isObject(raw.packages)) throw new LockfileError(`${lockfile} is missing packages`);

  const warnings: string[] = [];
  const packages: LockfilePackage[] = [];
  const entries = new Map<string, JsonObject>();

  for (const [key, value] of Object.entries(raw.packages)) {
    if (key === "") continue;
    if (!isObject(value)) {
      warnings.push(`package entry "${key}" is not an object; skipped`);
      continue;
    }
    if (value.link === true) {
      warnings.push(`package entry "${key}" is a link; skipped`);
      continue;
    }
    const name = packageEntryName(key, value);
    if (name === null) {
      warnings.push(`package entry "${key}" has no name; skipped`);
      continue;
    }
    const version = typeof value.version === "string" ? value.version : "";
    if (version.length === 0) {
      warnings.push(`package entry "${key}" has no version; skipped`);
      continue;
    }
    const resolved = typeof value.resolved === "string" ? value.resolved : null;
    const resolution = resolved ?? `${name}@${version}`;
    const pkg: LockfilePackage = {
      lockKey: key,
      ecosystem: "npm",
      name,
      version,
      resolution,
      registry: registryOf(resolved),
      integrity: typeof value.integrity === "string" ? value.integrity : null,
      os: stringArray(value.os),
      cpu: stringArray(value.cpu),
      libc: stringArray(value.libc),
    };
    packages.push(pkg);
    entries.set(key, value);
  }

  const byName = new Map<string, LockfilePackage>();
  for (const pkg of packages) {
    if (!byName.has(pkg.name)) byName.set(pkg.name, pkg);
  }

  const rootEntry = isObject(raw.packages[""]) ? raw.packages[""] : null;
  const rootName =
    rootEntry && typeof rootEntry.name === "string" && rootEntry.name.length > 0
      ? rootEntry.name
      : "root";
  const workspaces: LockfileWorkspace[] = [{ path: "", name: rootName }];

  const edges: LockfileEdge[] = [];
  const pushEdge = (
    from: GraphRef,
    name: string,
    range: string,
    type: DependencyType,
    optional: boolean,
    direct: boolean,
    to: GraphRef | null,
  ) => {
    edges.push({ from, to, name, range, type, optional, direct });
  };

  const rootRef: GraphRef = { kind: "workspace", key: "" };
  for (const [field, type, optional] of DEPENDENCY_GROUPS) {
    for (const [name, range] of Object.entries(stringRecord(rootEntry?.[field]))) {
      const node = byName.get(name);
      pushEdge(
        rootRef,
        name,
        range,
        type,
        optional || (type === "peer" && peerOptionalFlag(rootEntry, name)),
        true,
        node ? { kind: "package", key: node.lockKey } : null,
      );
    }
  }

  for (const pkg of packages) {
    const entry = entries.get(pkg.lockKey);
    if (!entry) continue;
    const from: GraphRef = { kind: "package", key: pkg.lockKey };
    for (const [field, type, optional] of DEPENDENCY_GROUPS) {
      for (const [name, range] of Object.entries(stringRecord(entry[field]))) {
        const node = byName.get(name);
        pushEdge(
          from,
          name,
          range,
          type,
          optional || (type === "peer" && peerOptionalFlag(entry, name)),
          false,
          node ? { kind: "package", key: node.lockKey } : null,
        );
      }
    }
  }

  return {
    lockfile: basename(lockfile),
    lockfileVersion: version,
    ecosystem: "npm",
    workspaces,
    packages,
    edges,
    warnings,
  };
}

export const npmLockAdapter: LockfileAdapter = {
  lockfile: "package-lock.json",
  ecosystem: "npm",
  async parse(_root, lockfilePath) {
    const text = readFileSync(lockfilePath, "utf8");
    return parseNpmLock(text, lockfilePath);
  },
};
