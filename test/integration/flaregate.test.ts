import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runScan } from "../../src/commands/scan.ts";
import { openStore } from "../../src/db/store.ts";
import { parseProjectLockfile } from "../../src/lockfiles/index.ts";
import type { LockfileEdge, LockfilePackage } from "../../src/lockfiles/types.ts";
import { buildReport } from "../../src/report/build.ts";

const REPO_ROOT = join(import.meta.dir, "../..");
const FLAREGATE_ROOT = join(REPO_ROOT, "vendor/flaregate");

function directEdges(edges: LockfileEdge[]): LockfileEdge[] {
  return edges.filter((edge) => edge.direct);
}

describe("Flaregate real-world integration", () => {
  test("pinned checkout contains the inspected Flaregate files", () => {
    const pkg = JSON.parse(readFileSync(join(FLAREGATE_ROOT, "package.json"), "utf8")) as {
      name?: string;
      devDependencies?: Record<string, string>;
    };
    expect(pkg.name).toBe("flaregate");
    expect(pkg.devDependencies?.typescript).toBe("7.0.2");
    const lockText = readFileSync(join(FLAREGATE_ROOT, "bun.lock"), "utf8");
    expect(lockText).toContain(`"lockfileVersion": 2`);
  });

  test("parses Flaregate's package.json and bun.lock into the expected graph", async () => {
    const { graph } = await parseProjectLockfile(FLAREGATE_ROOT);

    expect(graph.lockfile).toBe("bun.lock");
    expect(graph.lockfileVersion).toBe(2);
    expect(graph.ecosystem).toBe("npm");
    expect(graph.warnings).toEqual([]);
    expect(graph.workspaces).toEqual([{ path: "", name: "flaregate" }]);
    expect(graph.packages).toHaveLength(86);
    expect(graph.edges).toHaveLength(91);
    expect(graph.edges.filter((edge) => edge.to === null)).toHaveLength(0);

    const raw = Bun.JSONC.parse(readFileSync(join(FLAREGATE_ROOT, "bun.lock"), "utf8")) as {
      packages: Record<string, unknown[]>;
      workspaces: Record<string, unknown>;
    };
    const rawEdges = Object.values(raw.packages).reduce((sum, tuple) => {
      const info = (tuple[2] ?? {}) as Record<string, Record<string, string> | undefined>;
      return (
        sum +
        Object.keys(info.dependencies ?? {}).length +
        Object.keys(info.optionalDependencies ?? {}).length +
        Object.keys(info.peerDependencies ?? {}).length
      );
    }, 0);
    const root = (raw.workspaces[""] ?? {}) as Record<string, Record<string, string> | undefined>;
    const rawDirect =
      Object.keys(root.dependencies ?? {}).length +
      Object.keys(root.devDependencies ?? {}).length +
      Object.keys(root.optionalDependencies ?? {}).length +
      Object.keys(root.peerDependencies ?? {}).length;
    expect(graph.edges).toHaveLength(rawEdges + rawDirect);
  });

  test("discovers every direct dependency with its type and resolved version", async () => {
    const { graph } = await parseProjectLockfile(FLAREGATE_ROOT);
    const direct = directEdges(graph.edges);
    expect(direct).toHaveLength(6);

    const directPackages = direct.map((edge) => {
      const target = graph.packages.find((pkg) => pkg.lockKey === edge.to?.key);
      return {
        name: edge.name,
        range: edge.range,
        type: edge.type,
        version: target?.version,
      };
    });
    expect(directPackages).toEqual([
      { name: "oxc-parser", range: "^0.162.0", type: "production", version: "0.162.0" },
      { name: "oxc-resolver", range: "^11.25.0", type: "production", version: "11.25.0" },
      { name: "@biomejs/biome", range: "2.6.10", type: "development", version: "2.6.10" },
      { name: "@types/bun", range: "latest", type: "development", version: "1.4.5" },
      { name: "@types/node", range: "^22", type: "development", version: "22.20.8" },
      { name: "typescript", range: "7.0.2", type: "development", version: "7.0.2" },
    ]);
  });

  test("resolves nested packages at the nearest key, not the hoisted version", async () => {
    const { graph } = await parseProjectLockfile(FLAREGATE_ROOT);
    const byKey = new Map(graph.packages.map((pkg) => [pkg.lockKey, pkg]));

    expect(byKey.get("@types/node")?.version).toBe("22.20.8");
    expect(byKey.get("undici-types")?.version).toBe("6.21.0");
    expect(byKey.get("bun-types/@types/node")?.version).toBe("26.6.12");
    expect(byKey.get("bun-types/undici-types")?.version).toBe("8.14.1");
    expect(byKey.get("bun-types/@types/node/undici-types")?.version).toBe("8.9.0");

    const typesNodeEdge = graph.edges.find(
      (edge) =>
        edge.from.kind === "package" &&
        edge.from.key === "bun-types" &&
        edge.name === "@types/node",
    );
    expect(typesNodeEdge?.to).toEqual({ kind: "package", key: "bun-types/@types/node" });

    const undiciEdge = graph.edges.find(
      (edge) =>
        edge.from.kind === "package" &&
        edge.from.key === "bun-types/@types/node" &&
        edge.name === "undici-types",
    );
    expect(undiciEdge?.to).toEqual({
      kind: "package",
      key: "bun-types/@types/node/undici-types",
    });
  });

  test("preserves optional edges, platform restrictions, and peer edges", async () => {
    const { graph } = await parseProjectLockfile(FLAREGATE_ROOT);
    const byKey = new Map(graph.packages.map((pkg) => [pkg.lockKey, pkg]));

    const optionalEdge = graph.edges.find(
      (edge) =>
        edge.from.kind === "package" &&
        edge.from.key === "oxc-parser" &&
        edge.name === "@oxc-parser/binding-darwin-arm64",
    );
    expect(optionalEdge).toMatchObject({
      type: "optional",
      optional: true,
      direct: false,
      to: { kind: "package", key: "@oxc-parser/binding-darwin-arm64" },
    });

    const darwinArm64: LockfilePackage | undefined = byKey.get("@oxc-parser/binding-darwin-arm64");
    expect(darwinArm64?.os).toEqual(["darwin"]);
    expect(darwinArm64?.cpu).toEqual(["arm64"]);

    const biomeDarwin = byKey.get("@biomejs/cli-darwin-arm64");
    expect(biomeDarwin?.os).toEqual(["darwin"]);
    expect(biomeDarwin?.cpu).toEqual(["arm64"]);

    const peerEdges = graph.edges.filter(
      (edge) =>
        edge.from.kind === "package" &&
        edge.from.key === "@napi-rs/wasm-runtime" &&
        edge.type === "peer",
    );
    expect(peerEdges.map((edge) => edge.name).sort((a, b) => a.localeCompare(b))).toEqual([
      "@emnapi/core",
      "@emnapi/runtime",
    ]);
    expect(peerEdges.every((edge) => edge.optional === false)).toBe(true);
  });

  test("classifies platform-specific packages on the real lockfile", async () => {
    const base = mkdtempSync(join(tmpdir(), "repoweather-flaregate-"));
    try {
      const dbPath = join(base, "repoweather.db");
      await runScan(FLAREGATE_ROOT, { dbPath, now: "2027-01-01T00:00:00.000Z" });
      const store = openStore(dbPath);
      try {
        const report = buildReport(store, new Date("2027-01-01T00:00:00.000Z"), {
          os: "darwin",
          cpu: "x64",
          libc: null,
        });
        expect(report.counts.packages).toBe(86);
        expect(report.counts.platformIncompatible).toBeGreaterThan(0);
        expect(report.packages.find((pkg) => pkg.name === "@biomejs/cli-darwin-x64")).toMatchObject(
          {
            os: ["darwin"],
            cpu: ["x64"],
            platformStatus: "applicable",
            platformReasons: [],
          },
        );
        const linux = report.packages.find((pkg) => pkg.name === "@biomejs/cli-linux-x64");
        expect(linux).toMatchObject({ platformStatus: "incompatible" });
        expect(linux?.platformReasons[0]).toContain("os: host darwin not in [linux]");
        const arm64 = report.packages.find(
          (pkg) => pkg.name === "@oxc-parser/binding-darwin-arm64",
        );
        expect(arm64).toMatchObject({ platformStatus: "incompatible" });
        expect(arm64?.platformReasons[0]).toContain("cpu: host x64 not in [arm64]");
      } finally {
        store.close();
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  test("every resolved target points at a node in this graph", async () => {
    const { graph } = await parseProjectLockfile(FLAREGATE_ROOT);
    const packageKeys = new Set(graph.packages.map((pkg) => pkg.lockKey));
    const workspaceKeys = new Set(graph.workspaces.map((workspace) => workspace.path));

    for (const edge of graph.edges) {
      if (edge.to === null) continue;
      const keys = edge.to.kind === "package" ? packageKeys : workspaceKeys;
      expect(keys.has(edge.to.key)).toBe(true);
      expect(edge.from.kind === "workspace").toBe(edge.direct);
    }
  });
});
