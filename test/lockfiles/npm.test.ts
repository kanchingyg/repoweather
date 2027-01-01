import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { detectLockfile, parseProjectLockfile } from "../../src/lockfiles/index.ts";
import { parseNpmLock } from "../../src/lockfiles/npm.ts";

const NPM_LOCK = `{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "demo",
      "version": "1.0.0",
      "dependencies": { "foo": "^1.0.0", "gone": "^1.0.0" },
      "devDependencies": { "bar": "2.0.0" },
      "optionalDependencies": { "native": "1.0.0" }
    },
    "node_modules/foo": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.0.tgz",
      "integrity": "sha512-foo",
      "dependencies": { "shared": "^2.0.0" }
    },
    "node_modules/bar": { "version": "2.0.0", "dev": true },
    "node_modules/native": { "version": "1.0.0", "optional": true },
    "node_modules/shared": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/shared/-/shared-2.0.0.tgz",
      "integrity": "sha512-shared",
      "os": ["darwin"],
      "cpu": ["arm64"]
    },
    "packages/lib": { "link": true, "resolved": "packages/lib" }
  }
}`;

const TEMP_DIRS: string[] = [];

function makeTempDir(files: Record<string, string>): string {
  const base = mkdtempSync(join(tmpdir(), "repoweather-npm-"));
  TEMP_DIRS.push(base);
  for (const [name, text] of Object.entries(files)) {
    const path = join(base, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return base;
}

afterEach(() => {
  while (TEMP_DIRS.length > 0) {
    const dir = TEMP_DIRS.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("parseNpmLock", () => {
  test("normalizes root deps, package deps, platform fields, and skips links", () => {
    const graph = parseNpmLock(NPM_LOCK);
    expect(graph.lockfileVersion).toBe(3);
    expect(graph.ecosystem).toBe("npm");
    expect(graph.workspaces).toEqual([{ path: "", name: "demo" }]);
    expect(graph.packages.map((p) => p.name)).toEqual(["foo", "bar", "native", "shared"]);
    expect(graph.warnings).toEqual(['package entry "packages/lib" is a link; skipped']);

    const foo = graph.packages.find((p) => p.name === "foo");
    expect(foo).toMatchObject({
      lockKey: "node_modules/foo",
      version: "1.2.0",
      registry: "registry.npmjs.org",
      integrity: "sha512-foo",
      os: [],
      cpu: [],
      libc: [],
    });
    const shared = graph.packages.find((p) => p.name === "shared");
    expect(shared).toMatchObject({ os: ["darwin"], cpu: ["arm64"] });

    const rootEdges = graph.edges.filter((e) => e.from.kind === "workspace");
    expect(rootEdges.map((e) => [e.name, e.type, e.optional, e.direct, e.to === null])).toEqual([
      ["foo", "production", false, true, false],
      ["gone", "production", false, true, true],
      ["bar", "development", false, true, false],
      ["native", "optional", true, true, false],
    ]);
    const fooShared = graph.edges.find(
      (e) => e.from.key === "node_modules/foo" && e.name === "shared",
    );
    expect(fooShared).toMatchObject({ type: "production", direct: false, optional: false });
    expect(fooShared?.to).toEqual({ kind: "package", key: "node_modules/shared" });
  });

  test("rejects unsupported lockfile versions and missing packages", () => {
    expect(() => parseNpmLock(`{"lockfileVersion": 1, "dependencies": {}}`)).toThrow(
      "supported versions are 2 and 3",
    );
    expect(() => parseNpmLock(`{"lockfileVersion": 3}`)).toThrow("is missing packages");
    expect(() => parseNpmLock("{not json")).toThrow("Invalid");
  });
});

describe("npm lockfile detection", () => {
  test("detects package-lock.json and parses a project", async () => {
    const root = makeTempDir({
      "package.json": JSON.stringify({ name: "demo", version: "1.0.0" }),
      "package-lock.json": NPM_LOCK,
    });
    const adapter = detectLockfile(root);
    expect(adapter.lockfile).toBe("package-lock.json");
    const { adapter: parsedAdapter, graph } = await parseProjectLockfile(root);
    expect(parsedAdapter.lockfile).toBe("package-lock.json");
    expect(graph.ecosystem).toBe("npm");
    expect(graph.packages).toHaveLength(4);
  });

  test("still rejects pnpm-lock.yaml", () => {
    const root = makeTempDir({
      "package.json": "{}",
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
    });
    expect(() => detectLockfile(root)).toThrow("Unsupported lockfile: pnpm-lock.yaml");
  });
});
