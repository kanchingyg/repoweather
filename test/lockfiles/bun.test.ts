import { describe, expect, test } from "bun:test";
import { lockKeySegments, parseBunLock } from "../../src/lockfiles/bun.ts";

describe("lockKeySegments", () => {
  test("keeps scoped packages as one segment", () => {
    expect(lockKeySegments("bun-types/@types/node/undici-types")).toEqual([
      "bun-types",
      "@types/node",
      "undici-types",
    ]);
    expect(lockKeySegments("@scope/pkg")).toEqual(["@scope/pkg"]);
  });
});

describe("parseBunLock", () => {
  test("normalizes direct, transitive, optional, peer, optionalPeers, and platform metadata", () => {
    const graph = parseBunLock(
      `{
        "lockfileVersion": 2,
        "workspaces": {
          "": {
            "name": "demo",
            "dependencies": { "root-pkg": "^1.0.0" },
            "devDependencies": { "dev-pkg": "1.0.0" },
          },
        },
        "packages": {
          "root-pkg": ["root-pkg@1.2.0", "", {
            "dependencies": { "shared": "^2.0.0" },
            "optionalDependencies": { "native-mac": "1.0.0" },
            "peerDependencies": { "peer-pkg": "^1.0.0", "peer-opt": "^1.0.0" },
            "optionalPeers": ["peer-opt"],
          }, "sha512-root"],
          "dev-pkg": ["dev-pkg@1.0.0", "", {}, "sha512-dev"],
          "shared": ["shared@2.0.0", "", {}, "sha512-shared"],
          "native-mac": ["native-mac@1.0.0", "", { "os": "darwin", "cpu": ["arm64"] }, "sha512-native"],
          "peer-pkg": ["peer-pkg@1.5.0", "", {}, "sha512-peer"],
          "peer-opt": ["peer-opt@1.1.0", "", {}, "sha512-peer-opt"],
        },
      }`,
    );

    expect(graph.lockfileVersion).toBe(2);
    expect(graph.workspaces).toEqual([{ path: "", name: "demo" }]);
    expect(graph.packages).toHaveLength(6);
    expect(graph.edges).toHaveLength(6);
    expect(graph.warnings).toEqual([]);

    const direct = graph.edges.filter((edge) => edge.direct);
    expect(direct.map((edge) => [edge.name, edge.type])).toEqual([
      ["root-pkg", "production"],
      ["dev-pkg", "development"],
    ]);

    const optional = graph.edges.find(
      (edge) => edge.from.key === "root-pkg" && edge.name === "native-mac",
    );
    expect(optional).toMatchObject({
      type: "optional",
      optional: true,
      direct: false,
      to: { kind: "package", key: "native-mac" },
    });

    const peer = graph.edges.find(
      (edge) => edge.from.key === "root-pkg" && edge.name === "peer-pkg",
    );
    expect(peer).toMatchObject({ type: "peer", optional: false });

    const optionalPeer = graph.edges.find(
      (edge) => edge.from.key === "root-pkg" && edge.name === "peer-opt",
    );
    expect(optionalPeer).toMatchObject({ type: "peer", optional: true });

    const native = graph.packages.find((pkg) => pkg.name === "native-mac");
    expect(native).toMatchObject({ os: ["darwin"], cpu: ["arm64"], libc: [] });
  });

  test("resolves package dependencies from the nearest nested key", () => {
    const graph = parseBunLock(`{
      "lockfileVersion": 2,
      "workspaces": { "": { "name": "nested" } },
      "packages": {
        "top": ["top@1.0.0", "", {}, "sha512-top"],
        "wrapper": ["wrapper@1.0.0", "", { "dependencies": { "top": "^2.0.0" } }, "sha512-wrapper"],
        "wrapper/top": ["top@2.0.0", "", { "dependencies": { "leaf": "^1.0.0" } }, "sha512-top2"],
        "wrapper/top/leaf": ["leaf@1.2.0", "", {}, "sha512-leaf"],
        "leaf": ["leaf@0.9.0", "", {}, "sha512-leaf-old"],
      },
    }`);

    const wrapperTop = graph.edges.find(
      (edge) => edge.from.key === "wrapper" && edge.name === "top",
    );
    expect(wrapperTop?.to).toEqual({ kind: "package", key: "wrapper/top" });

    const nestedLeaf = graph.edges.find(
      (edge) => edge.from.key === "wrapper/top" && edge.name === "leaf",
    );
    expect(nestedLeaf?.to).toEqual({ kind: "package", key: "wrapper/top/leaf" });
  });

  test("preserves unresolved edges", () => {
    const graph = parseBunLock(`{
      "lockfileVersion": 2,
      "workspaces": { "": { "name": "missing", "dependencies": { "gone": "^1.0.0" } } },
      "packages": {},
    }`);
    expect(graph.edges).toHaveLength(1);
    expect(graph.edges[0]?.to).toBeNull();
  });

  test("rejects unsupported lockfile versions and malformed files", () => {
    expect(() => parseBunLock(`{"lockfileVersion": 0, "workspaces": {}, "packages": {}}`)).toThrow(
      "supported versions are 1, 2, and 3",
    );
    expect(() => parseBunLock("{not json")).toThrow("Invalid");
    expect(() => parseBunLock(`{"lockfileVersion": 2, "workspaces": {}}`)).toThrow(
      "missing packages",
    );
  });
});
