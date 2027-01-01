export type DependencyType = "production" | "development" | "optional" | "peer";
export type NodeKind = "workspace" | "package";

export interface GraphRef {
  kind: NodeKind;
  key: string;
}

export interface LockfileWorkspace {
  path: string;
  name: string;
}

export interface LockfilePackage {
  lockKey: string;
  ecosystem: string;
  name: string;
  version: string;
  resolution: string;
  registry: string | null;
  integrity: string | null;
  os: string[];
  cpu: string[];
  libc: string[];
}

export interface LockfileEdge {
  from: GraphRef;
  to: GraphRef | null;
  name: string;
  range: string;
  type: DependencyType;
  optional: boolean;
  direct: boolean;
}

export interface ParsedLockfile {
  lockfile: string;
  lockfileVersion: number;
  ecosystem: string;
  workspaces: LockfileWorkspace[];
  packages: LockfilePackage[];
  edges: LockfileEdge[];
  warnings: string[];
}

export interface LockfileAdapter {
  lockfile: string;
  ecosystem: string;
  parse(root: string, lockfilePath: string): Promise<ParsedLockfile>;
}

export class LockfileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LockfileError";
  }
}
