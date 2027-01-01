import { describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { runScan } from "../../src/commands/scan.ts";
import { openStore } from "../../src/db/store.ts";
import { buildReport } from "../../src/report/build.ts";
import { renderReport } from "../../src/report/render.ts";
import { makeProject } from "../helpers.ts";

const packageBase = {
  ecosystem: "npm",
  observedAt: "2027-01-01T00:00:00.000Z",
  found: true,
  latestReleasePublishedAt: null,
  firstReleasePublishedAt: null,
  dependentReposCount: null,
  dependentPackagesCount: null,
  downloads: null,
  status: "active",
  sourceUrl: "https://packages.example.test/lookup",
  rawJson: "{}",
};

const repoBase = {
  host: "github.com",
  observedAt: "2027-01-01T00:00:00.000Z",
  found: true,
  archived: false,
  fork: false,
  stargazersCount: null,
  forksCount: null,
  openIssuesCount: null,
  subscribersCount: null,
  tagsCount: null,
  latestTagPublishedAt: null,
  language: "TypeScript",
  sourceUrl: "https://repos.example.test/lookup",
  rawJson: "{}",
};

describe("buildReport", () => {
  test("reports outdated, maintenance, missing metadata, and transitive packages", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const store = openStore(project.dbPath);
      try {
        store.insertPackageObservation({
          ...packageBase,
          name: "foo",
          repositoryUrl: "https://github.com/acme/foo",
          licenses: "MIT",
          latestReleaseVersion: "1.5.0",
        });
        store.insertPackageObservation({
          ...packageBase,
          name: "bar",
          found: false,
          repositoryUrl: null,
          licenses: null,
          latestReleaseVersion: null,
        });
        store.insertPackageObservation({
          ...packageBase,
          name: "shared",
          repositoryUrl: "https://github.com/acme/shared",
          licenses: null,
          latestReleaseVersion: "2.0.0",
        });
        store.insertRepoObservation({
          ...repoBase,
          fullName: "acme/foo",
          archived: true,
          pushedAt: "2025-01-01T00:00:00.000Z",
          license: "MIT",
        });
        store.insertRepoObservation({
          ...repoBase,
          fullName: "acme/shared",
          pushedAt: "2026-12-25T00:00:00.000Z",
          license: "ISC",
        });

        const report = buildReport(store, new Date("2027-01-01T00:00:00.000Z"));
        expect(report.counts).toEqual({
          packages: 3,
          direct: 2,
          transitiveOnly: 1,
          outdated: 1,
          maintenanceSignals: 1,
          missingMetadata: 2,
          unresolvedEdges: 0,
          notEnrichedPackages: 0,
        });
        expect(report.findings.outdated).toEqual([
          { name: "foo", version: "1.0.0", latestVersion: "1.5.0" },
        ]);
        expect(report.findings.maintenance[0]).toMatchObject({
          name: "foo",
          archived: true,
          stale: true,
          repository: "github.com/acme/foo",
          daysSincePush: 730,
        });
        expect(report.findings.missingMetadata).toEqual([
          { name: "bar", version: "2.0.0", issue: "package-not-found" },
          { name: "shared", version: "2.0.0", issue: "missing-license" },
        ]);
        expect(report.changes).toBeNull();

        const shared = report.packages.find((pkg) => pkg.name === "shared");
        expect(shared).toMatchObject({
          direct: false,
          dependencyTypes: ["production"],
          license: null,
          outdated: false,
          metadataStatus: "complete",
        });
        const foo = report.packages.find((pkg) => pkg.name === "foo");
        expect(foo).toMatchObject({
          direct: true,
          dependencyTypes: ["production"],
          outdated: true,
          metadataStatus: "complete",
        });

        const rendered = renderReport(report);
        expect(rendered).toContain("Outdated (1)");
        expect(rendered).toContain("foo@1.0.0 -> 1.5.0");
        expect(rendered).toContain("Upstream maintenance signals (1)");
        expect(rendered).toContain("Missing metadata (2)");
        expect(rendered).toContain("no previous scan");
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("computes added, removed, upgraded, and downgraded packages between scans", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });

      writeFileSync(
        join(project.root, "bun.lock"),
        `{
          "lockfileVersion": 2,
          "workspaces": {
            "": {
              "name": "demo",
              "dependencies": { "foo": "^1.2.0", "baz": "^1.0.0" },
              "devDependencies": { "bar": "1.9.0" },
            },
          },
          "packages": {
            "foo": ["foo@1.2.0", "", {}, "sha512-foo"],
            "bar": ["bar@1.9.0", "", {}, "sha512-bar"],
            "baz": ["baz@1.0.0", "", {}, "sha512-baz"],
          },
        }
      `,
      );
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-02T00:00:00.000Z" });

      const store = openStore(project.dbPath);
      try {
        const report = buildReport(store, new Date("2027-01-02T00:00:00.000Z"));
        expect(report.changes).toEqual({
          previousScanId: 1,
          previousScannedAt: "2027-01-01T00:00:00.000Z",
          added: [{ ecosystem: "npm", name: "baz", version: "1.0.0" }],
          removed: [{ ecosystem: "npm", name: "shared", version: "2.0.0" }],
          upgraded: [{ ecosystem: "npm", name: "foo", from: "1.0.0", to: "1.2.0" }],
          downgraded: [{ ecosystem: "npm", name: "bar", from: "2.0.0", to: "1.9.0" }],
        });
        expect(report.counts.notEnrichedPackages).toBe(3);
        expect(renderReport(report)).toContain("+1 added, -1 removed, 1 upgraded, 1 downgraded");
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });
});
