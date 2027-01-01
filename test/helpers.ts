import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const DEMO_LOCK = `{
  "lockfileVersion": 2,
  "workspaces": {
    "": {
      "name": "demo",
      "dependencies": { "foo": "^1.0.0" },
      "devDependencies": { "bar": "2.0.0" },
    },
  },
  "packages": {
    "foo": ["foo@1.0.0", "", { "dependencies": { "shared": "^2.0.0" } }, "sha512-foo"],
    "bar": ["bar@2.0.0", "", {}, "sha512-bar"],
    "shared": ["shared@2.0.0", "", {}, "sha512-shared"],
  },
}
`;

export function makeProject(
  lockText = DEMO_LOCK,
  manifest: Record<string, unknown> = { name: "demo", version: "1.0.0" },
): { root: string; dbPath: string; cleanup: () => void } {
  const base = mkdtempSync(join(tmpdir(), "repoweather-test-"));
  const root = join(base, "project");
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, "package.json"), JSON.stringify(manifest, null, 2));
  writeFileSync(join(root, "bun.lock"), lockText);
  return {
    root,
    dbPath: join(base, "repoweather.db"),
    cleanup: () => rmSync(base, { recursive: true, force: true }),
  };
}
