import { readFileSync } from "node:fs";
import { basename } from "node:path";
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

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown): string[] {
  if (typeof value === "string" && value.length > 0) return [value];
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function stringRecord(value: unknown): Record<string, string> {
  if (!isObject(value)) return {};
  const out: Record<string, string> = {};
  for (const [key, raw] of Object.entries(value)) {
    if (typeof raw === "string") out[key] = raw;
  }
  return out;
}

function parseResolution(resolution: string): { name: string; version: string } | null {
  const at = resolution.lastIndexOf("@");
  if (at <= 0 || at === resolution.length - 1) return null;
  const name = resolution.slice(0, at);
  const version = resolution.slice(at + 1);
  return name && version ? { name, version } : null;
}

/**
 * Splits a Bun lock key into package segments. Scoped packages count as one segment:
 * "bun-types/@types/node" -> ["bun-types", "@types/node"].
 */
export function lockKeySegments(key: string): string[] {
  const raw = key.split("/");
  const segments: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const part = raw[i];
    if (!part) continue;
    if (part.startsWith("@") && raw[i + 1]) {
      segments.push(`${part}/${raw[i + 1]}`);
      i++;
    } else {
      segments.push(part);
    }
  }
  return segments;
}

function resolvePackageKey(
  parentKey: string | null,
  dependencyName: string,
  packageKeys: Set<string>,
): string | null {
  const ancestors: string[] = [];
  if (parentKey) {
    const segments = lockKeySegments(parentKey);
    for (let length = segments.length; length >= 0; length--) {
      ancestors.push(segments.slice(0, length).join("/"));
    }
  } else {
    ancestors.push("");
  }
  for (const prefix of ancestors) {
    const candidate = prefix ? `${prefix}/${dependencyName}` : dependencyName;
    if (packageKeys.has(candidate)) return candidate;
  }
  return null;
}

function parsePackageInfo(tuple: unknown[]): {
  info: JsonObject;
  registry: string | null;
  integrity: string | null;
} {
  if (tuple.length >= 4) {
    return {
      info: isObject(tuple[2]) ? tuple[2] : {},
      registry: typeof tuple[1] === "string" ? tuple[1] : null,
      integrity: typeof tuple[3] === "string" ? tuple[3] : null,
    };
  }
  return {
    info: isObject(tuple[1]) ? tuple[1] : {},
    registry: null,
    integrity: null,
  };
}

export function parseBunLock(text: string, lockfile = "bun.lock"): ParsedLockfile {
  let raw: unknown;
  try {
    raw = Bun.JSONC.parse(text);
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
  if (version < 1 || version > 3) {
    throw new LockfileError(
      `${lockfile} uses lockfileVersion ${version}; supported versions are 1, 2, and 3`,
    );
  }
  if (!isObject(raw.workspaces)) throw new LockfileError(`${lockfile} is missing workspaces`);
  if (!isObject(raw.packages)) throw new LockfileError(`${lockfile} is missing packages`);

  const warnings: string[] = [];
  const workspaces: LockfileWorkspace[] = [];
  const workspaceByName = new Map<string, string>();
  const workspaceEntries: Array<{ workspace: LockfileWorkspace; raw: JsonObject }> = [];

  for (const [path, value] of Object.entries(raw.workspaces)) {
    if (!isObject(value)) {
      warnings.push(`workspace "${path}" is not an object; skipped`);
      continue;
    }
    const name =
      typeof value.name === "string" && value.name.length > 0
        ? value.name
        : path === ""
          ? basename(process.cwd())
          : path;
    const workspace = { path, name };
    workspaces.push(workspace);
    workspaceEntries.push({ workspace, raw: value });
    workspaceByName.set(name, path);
  }

  const packages: LockfilePackage[] = [];
  const packageByKey = new Map<string, LockfilePackage>();
  const rawInfoByKey = new Map<string, JsonObject>();

  for (const [lockKey, tuple] of Object.entries(raw.packages)) {
    if (!Array.isArray(tuple) || typeof tuple[0] !== "string") {
      warnings.push(`package entry "${lockKey}" has an unsupported tuple; skipped`);
      continue;
    }
    const resolution = tuple[0];
    const parsed = parseResolution(resolution);
    if (!parsed) {
      warnings.push(`package entry "${lockKey}" has an unsupported resolution; skipped`);
      continue;
    }
    if (parsed.version.startsWith("workspace:")) continue;

    const { info, registry, integrity } = parsePackageInfo(tuple);
    const pkg: LockfilePackage = {
      lockKey,
      ecosystem: "npm",
      name: parsed.name,
      version: parsed.version,
      resolution,
      registry,
      integrity,
      os: stringArray(info.os),
      cpu: stringArray(info.cpu),
      libc: stringArray(info.libc),
    };
    packages.push(pkg);
    packageByKey.set(lockKey, pkg);
    rawInfoByKey.set(lockKey, info);
  }

  const edges: LockfileEdge[] = [];
  const packageKeys = new Set(packageByKey.keys());

  for (const [lockKey, info] of rawInfoByKey) {
    const from: GraphRef = { kind: "package", key: lockKey };
    const resolve = (name: string): GraphRef | null => {
      const resolvedKey = resolvePackageKey(lockKey, name, packageKeys);
      if (resolvedKey) return { kind: "package", key: resolvedKey };
      const workspacePath = workspaceByName.get(name);
      return workspacePath !== undefined ? { kind: "workspace", key: workspacePath } : null;
    };
    const deps = stringRecord(info.dependencies);
    const optional = stringRecord(info.optionalDependencies);
    const peers = stringRecord(info.peerDependencies);
    const optionalPeers = new Set(stringArray(info.optionalPeers));
    for (const [name, range] of Object.entries(deps)) {
      edges.push({
        from,
        to: resolve(name),
        name,
        range,
        type: "production",
        optional: false,
        direct: false,
      });
    }
    for (const [name, range] of Object.entries(optional)) {
      edges.push({
        from,
        to: resolve(name),
        name,
        range,
        type: "optional",
        optional: true,
        direct: false,
      });
    }
    for (const [name, range] of Object.entries(peers)) {
      edges.push({
        from,
        to: resolve(name),
        name,
        range,
        type: "peer",
        optional: optionalPeers.has(name),
        direct: false,
      });
    }
  }

  for (const { workspace, raw: info } of workspaceEntries) {
    const from: GraphRef = { kind: "workspace", key: workspace.path };
    const resolve = (name: string, range: string): GraphRef | null => {
      const localPath = workspaceByName.get(name);
      if (range.startsWith("workspace:") && localPath !== undefined) {
        return { kind: "workspace", key: localPath };
      }
      const packageKey = resolvePackageKey(null, name, packageKeys);
      if (packageKey) return { kind: "package", key: packageKey };
      return localPath !== undefined ? { kind: "workspace", key: localPath } : null;
    };
    const groups: Array<[string, DependencyType, boolean]> = [
      ["dependencies", "production", false],
      ["devDependencies", "development", false],
      ["optionalDependencies", "optional", true],
      ["peerDependencies", "peer", false],
    ];
    const optionalPeers = new Set(stringArray(info.optionalPeers));
    for (const [field, type, optional] of groups) {
      for (const [name, range] of Object.entries(stringRecord(info[field]))) {
        edges.push({
          from,
          to: resolve(name, range),
          name,
          range,
          type,
          optional: optional || (type === "peer" && optionalPeers.has(name)),
          direct: true,
        });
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

export const bunLockAdapter: LockfileAdapter = {
  lockfile: "bun.lock",
  ecosystem: "npm",
  async parse(_root, lockfilePath) {
    const text = readFileSync(lockfilePath, "utf8");
    return parseBunLock(text, lockfilePath);
  },
};
