import type { StoredEdge, StoredPackage } from "../db/store.ts";
import type { PlatformStatus } from "./platform.ts";

type NodeKind = "workspace" | "package";

export interface DependencyPathStep {
  kind: NodeKind;
  key: string;
  name: string;
  version: string | null;
  declaredRange: string;
  type: string;
  optional: boolean;
}

export interface DependencyPath {
  workspace: string;
  direct: boolean;
  steps: DependencyPathStep[];
}

interface GraphEdge {
  from: string;
  fromKind: NodeKind;
  fromKey: string;
  to: string;
  toKind: NodeKind;
  toKey: string;
  name: string;
  declaredRange: string;
  depType: string;
  optional: boolean;
}

function nodeId(kind: NodeKind, key: string): string {
  return `${kind}:${key}`;
}

function makeStep(
  kind: NodeKind,
  key: string,
  name: string,
  edge: { declaredRange: string; depType: string; optional: boolean },
  packages: Map<string, StoredPackage>,
): DependencyPathStep {
  if (kind === "package") {
    const pkg = packages.get(key);
    return {
      kind,
      key,
      name: pkg?.name ?? name,
      version: pkg?.version ?? null,
      declaredRange: edge.declaredRange,
      type: edge.depType,
      optional: edge.optional,
    };
  }
  return {
    kind,
    key,
    name: key === "" ? "(root)" : key,
    version: null,
    declaredRange: edge.declaredRange,
    type: edge.depType,
    optional: edge.optional,
  };
}

/**
 * Finds one shortest dependency path per direct workspace edge that reaches the
 * target package node. Cycles are ignored by following decreasing hop distance.
 */
export function findDependencyPaths(
  edges: StoredEdge[],
  packages: StoredPackage[],
  targetLockKey: string,
): DependencyPath[] {
  const packageByKey = new Map(packages.map((pkg) => [pkg.lockKey, pkg]));
  if (!packageByKey.has(targetLockKey)) return [];
  const targetNode = nodeId("package", targetLockKey);

  const graphEdges: GraphEdge[] = [];
  const outgoing = new Map<string, GraphEdge[]>();
  const incoming = new Map<string, GraphEdge[]>();
  for (const edge of edges) {
    if (edge.toKind === null || edge.toKey === null) continue;
    const from = nodeId(edge.fromKind, edge.fromKey);
    const to = nodeId(edge.toKind, edge.toKey);
    const graphEdge: GraphEdge = {
      from,
      fromKind: edge.fromKind,
      fromKey: edge.fromKey,
      to,
      toKind: edge.toKind,
      toKey: edge.toKey,
      name: edge.name,
      declaredRange: edge.declaredRange,
      depType: edge.depType,
      optional: edge.optional,
    };
    graphEdges.push(graphEdge);
    const outgoingList = outgoing.get(from);
    if (outgoingList) outgoingList.push(graphEdge);
    else outgoing.set(from, [graphEdge]);
    const incomingList = incoming.get(to);
    if (incomingList) incomingList.push(graphEdge);
    else incoming.set(to, [graphEdge]);
  }

  for (const list of outgoing.values()) {
    list.sort((a, b) => a.name.localeCompare(b.name) || a.to.localeCompare(b.to));
  }

  const distance = new Map<string, number>([[targetNode, 0]]);
  const queue = [targetNode];
  for (let head = 0; head < queue.length; head++) {
    const current = queue[head];
    if (current === undefined) continue;
    const currentDistance = distance.get(current) ?? 0;
    for (const edge of incoming.get(current) ?? []) {
      if (distance.has(edge.from)) continue;
      distance.set(edge.from, currentDistance + 1);
      queue.push(edge.from);
    }
  }

  const paths: DependencyPath[] = [];
  const seen = new Set<string>();
  for (const edge of graphEdges) {
    if (edge.fromKind !== "workspace") continue;
    const toDistance = distance.get(edge.to);
    if (toDistance === undefined) continue;
    let currentDistance = toDistance;

    const steps: DependencyPathStep[] = [
      makeStep(
        edge.toKind,
        edge.toKey,
        edge.name,
        {
          declaredRange: edge.declaredRange,
          depType: edge.depType,
          optional: edge.optional,
        },
        packageByKey,
      ),
    ];
    let current = edge.to;
    let guard = 0;
    while (current !== targetNode) {
      guard++;
      if (guard > edges.length + 1) break;
      const nextDistance = currentDistance - 1;
      const next = (outgoing.get(current) ?? []).find(
        (candidate) => distance.get(candidate.to) === nextDistance,
      );
      if (!next) break;
      steps.push(
        makeStep(
          next.toKind,
          next.toKey,
          next.name,
          {
            declaredRange: next.declaredRange,
            depType: next.depType,
            optional: next.optional,
          },
          packageByKey,
        ),
      );
      current = next.to;
      currentDistance = nextDistance;
    }
    if (current !== targetNode) continue;

    const key = `${edge.fromKey}|${steps.map((step) => `${step.kind}:${step.key}`).join(">")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    paths.push({ workspace: edge.fromKey, direct: steps.length === 1, steps });
  }

  paths.sort((a, b) => {
    if (a.direct !== b.direct) return a.direct ? -1 : 1;
    const workspaceOrder = a.workspace.localeCompare(b.workspace);
    if (workspaceOrder !== 0) return workspaceOrder;
    return pathKey(a).localeCompare(pathKey(b));
  });
  return paths;
}

export function pathKey(path: DependencyPath): string {
  return `${path.workspace}|${path.steps.map((step) => `${step.kind}:${step.key}`).join(">")}`;
}

function compareSemver(a: string, b: string): number | null {
  try {
    return Bun.semver.order(a, b);
  } catch {
    return null;
  }
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

export interface UpgradeDescriptionInput {
  name: string;
  installedVersion: string;
  platformStatus: PlatformStatus;
  platformReasons: string[];
  patchedVersion: string | null;
  latestVersion: string | null;
  paths: DependencyPath[];
}

export interface UpgradeDescription {
  latestSatisfiesPatch: boolean | null;
  upgrade: string;
}

export function describeUpgrade(input: UpgradeDescriptionInput): UpgradeDescription {
  const { name, installedVersion, patchedVersion, latestVersion, paths } = input;
  const parts: string[] = [];

  if (input.platformStatus === "incompatible") {
    parts.push(
      `not applicable on this host (${input.platformReasons.join("; ")}); upgrade only for target platforms`,
    );
  } else if (input.platformStatus === "unknown") {
    parts.push(
      `host applicability unknown (${input.platformReasons.join("; ")}); verify platform before upgrading`,
    );
  }

  let latestSatisfiesPatch: boolean | null = null;
  if (patchedVersion !== null) {
    const directPaths = paths.filter((path) => path.direct);
    const transitivePaths = paths.filter((path) => !path.direct);
    if (directPaths.length > 0) {
      const ranges = unique(
        directPaths
          .map((path) => path.steps[0]?.declaredRange)
          .filter((range): range is string => range !== undefined),
      );
      const suffix = ranges.length > 0 ? ` (declared ${ranges.join(", ")})` : "";
      parts.push(
        `upgrade ${name} from ${installedVersion} to >= ${patchedVersion} in package.json${suffix}`,
      );
    }
    if (transitivePaths.length > 0) {
      const roots = unique(
        transitivePaths
          .map((path) => path.steps[0]?.name)
          .filter((root): root is string => root !== undefined),
      );
      parts.push(
        `transitive via ${roots.join(", ")}; upgrade the parent or add an override so ${name} resolves to >= ${patchedVersion}`,
      );
    }
    if (directPaths.length === 0 && transitivePaths.length === 0) {
      parts.push(`upgrade ${name} from ${installedVersion} to >= ${patchedVersion}`);
    }
    if (latestVersion !== null) {
      const order = compareSemver(latestVersion, patchedVersion);
      if (order === null) {
        parts.push(
          `latest published ${latestVersion} could not be compared with patched ${patchedVersion}`,
        );
      } else {
        latestSatisfiesPatch = order >= 0;
        parts.push(
          latestSatisfiesPatch
            ? `latest published ${latestVersion} satisfies the fix`
            : `latest published ${latestVersion} is below the fixed version ${patchedVersion}`,
        );
      }
    }
  } else {
    parts.push(`no fixed version found in matched OSV range; remove or replace ${name}`);
    if (latestVersion !== null) parts.push(`latest published is ${latestVersion}`);
  }

  return { latestSatisfiesPatch, upgrade: parts.join("; ") };
}
