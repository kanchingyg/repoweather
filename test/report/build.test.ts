import { describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { runScan } from "../../src/commands/scan.ts";
import { openStore } from "../../src/db/store.ts";
import type { VersionMatchEvidence } from "../../src/osv/match.ts";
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
          outdatedNotApplicable: 0,
          platformIncompatible: 0,
          platformUnknown: 0,
          vulnerabilities: 0,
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
          versionStatus: "current",
          platformStatus: "applicable",
          metadataStatus: "complete",
        });
        const foo = report.packages.find((pkg) => pkg.name === "foo");
        expect(foo).toMatchObject({
          direct: true,
          dependencyTypes: ["production"],
          versionStatus: "outdated",
          platformStatus: "applicable",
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

  test("separates version status from host platform applicability", async () => {
    const project = makeProject(`{
      "lockfileVersion": 2,
      "workspaces": {
        "": {
          "name": "demo",
          "dependencies": { "foo": "^1.0.0", "bar": "^2.0.0" },
        },
      },
      "packages": {
        "foo": ["foo@1.0.0", "", { "dependencies": { "shared": "^2.0.0" }, "os": ["linux"] }, "sha512-foo"],
        "bar": ["bar@2.0.0", "", { "cpu": ["arm64"] }, "sha512-bar"],
        "shared": ["shared@2.0.0", "", { "libc": ["glibc"] }, "sha512-shared"],
      },
    }
    `);
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const store = openStore(project.dbPath);
      try {
        store.insertPackageObservation({
          ...packageBase,
          name: "foo",
          repositoryUrl: null,
          licenses: null,
          latestReleaseVersion: "1.5.0",
        });
        store.insertPackageObservation({
          ...packageBase,
          name: "bar",
          repositoryUrl: null,
          licenses: null,
          latestReleaseVersion: "2.0.0",
        });
        store.insertPackageObservation({
          ...packageBase,
          name: "shared",
          repositoryUrl: null,
          licenses: null,
          latestReleaseVersion: "2.0.0",
        });

        const host = { os: "darwin", cpu: "x64", libc: null };
        const report = buildReport(store, new Date("2027-01-01T00:00:00.000Z"), host);
        expect(report.platform).toEqual(host);
        expect(report.counts).toEqual({
          packages: 3,
          direct: 2,
          transitiveOnly: 1,
          outdated: 0,
          outdatedNotApplicable: 1,
          platformIncompatible: 2,
          platformUnknown: 1,
          vulnerabilities: 0,
          maintenanceSignals: 0,
          missingMetadata: 3,
          unresolvedEdges: 0,
          notEnrichedPackages: 0,
        });
        expect(report.findings.outdated).toEqual([]);

        expect(report.packages.find((pkg) => pkg.name === "foo")).toMatchObject({
          versionStatus: "outdated",
          platformStatus: "incompatible",
          platformReasons: ["os: host darwin not in [linux]"],
          latestVersion: "1.5.0",
        });
        expect(report.packages.find((pkg) => pkg.name === "bar")).toMatchObject({
          versionStatus: "current",
          platformStatus: "incompatible",
          platformReasons: ["cpu: host x64 not in [arm64]"],
        });
        expect(report.packages.find((pkg) => pkg.name === "shared")).toMatchObject({
          versionStatus: "current",
          platformStatus: "unknown",
          platformReasons: ["libc: host value unknown; package allows [glibc]"],
        });

        const rendered = renderReport(report, { all: true });
        expect(rendered).toContain("Host platform: darwin/x64");
        expect(rendered).toContain("not applicable to this host suppressed");
        expect(rendered).toContain("foo@1.0.0");
        expect(rendered).toContain("platform incompatible (os: host darwin not in [linux])");
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("reports traceable vulnerability findings without scores", async () => {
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
          latestReleaseVersion: "1.0.0",
        });
        const activeId = store.insertVulnerabilityRecord({
          osvId: "GHSA-active-0001",
          observedAt: "2027-01-01T00:00:00.000Z",
          modified: "2026-12-01T00:00:00.000Z",
          withdrawnAt: null,
          summary: "Active issue",
          aliases: ["CVE-2026-0002"],
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N" }],
          sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
          rawJson: "{}",
        });
        const withdrawnId = store.insertVulnerabilityRecord({
          osvId: "GHSA-withdrawn-0001",
          observedAt: "2027-01-01T00:00:00.000Z",
          modified: "2026-12-01T00:00:00.000Z",
          withdrawnAt: "2026-12-15T00:00:00.000Z",
          summary: "Withdrawn issue",
          aliases: [],
          severity: [],
          sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-withdrawn-0001",
          rawJson: "{}",
        });
        const evidence: VersionMatchEvidence[] = [
          {
            kind: "range",
            rangeType: "SEMVER",
            events: [{ introduced: "0" }, { fixed: "1.1.0" }],
            explanation: "matched SEMVER range (introduced 0, fixed 1.1.0)",
          },
        ];
        store.insertVulnerabilityQuery({
          ecosystem: "npm",
          name: "foo",
          version: "1.0.0",
          observedAt: "2027-01-01T00:00:00.000Z",
          status: "ok",
          sourceUrl: "https://api.osv.dev/v1/querybatch",
          responseJson: "{}",
          error: null,
          matches: [
            {
              vulnerabilityRecordId: activeId,
              osvId: "GHSA-active-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
            },
            {
              vulnerabilityRecordId: withdrawnId,
              osvId: "GHSA-withdrawn-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-withdrawn-0001",
            },
            {
              vulnerabilityRecordId: activeId,
              osvId: "GHSA-active-0001",
              evidence: [],
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
            },
          ],
        });
        store.insertVulnerabilityQuery({
          ecosystem: "npm",
          name: "foo",
          version: "1.0.0",
          observedAt: "2027-01-01T00:00:01.000Z",
          status: "error",
          sourceUrl: "https://api.osv.dev/v1/querybatch",
          responseJson: "null",
          error: "HTTP 500",
          matches: [
            {
              vulnerabilityRecordId: activeId,
              osvId: "GHSA-active-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
            },
          ],
        });

        const report = buildReport(store, new Date("2027-01-01T00:00:00.000Z"), {
          os: "darwin",
          cpu: "x64",
          libc: null,
        });
        expect(report.counts.vulnerabilities).toBe(0);
        expect(report.findings.vulnerabilities).toEqual([]);

        store.insertVulnerabilityQuery({
          ecosystem: "npm",
          name: "foo",
          version: "1.0.0",
          observedAt: "2027-01-01T00:00:02.000Z",
          status: "ok",
          sourceUrl: "https://api.osv.dev/v1/querybatch",
          responseJson: "{}",
          error: null,
          matches: [
            {
              vulnerabilityRecordId: activeId,
              osvId: "GHSA-active-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
            },
            {
              vulnerabilityRecordId: withdrawnId,
              osvId: "GHSA-withdrawn-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-withdrawn-0001",
            },
          ],
        });

        const enriched = buildReport(store, new Date("2027-01-01T00:00:00.000Z"), {
          os: "darwin",
          cpu: "x64",
          libc: null,
        });
        expect(enriched.counts.vulnerabilities).toBe(1);
        expect(enriched.findings.vulnerabilities).toEqual([
          {
            osvId: "GHSA-active-0001",
            ecosystem: "npm",
            name: "foo",
            version: "1.0.0",
            platformStatus: "applicable",
            aliases: ["CVE-2026-0002"],
            summary: "Active issue",
            severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N" }],
            evidence,
            vulnerableRange: "< 1.1.0",
            patchedVersion: "1.1.0",
            latestVersion: "1.0.0",
            latestSatisfiesPatch: false,
            paths: [
              {
                workspace: "",
                direct: true,
                steps: [
                  {
                    kind: "package",
                    key: "foo",
                    name: "foo",
                    version: "1.0.0",
                    declaredRange: "^1.0.0",
                    type: "production",
                    optional: false,
                  },
                ],
              },
            ],
            upgrade:
              "upgrade foo from 1.0.0 to >= 1.1.0 in package.json (declared ^1.0.0); latest published 1.0.0 is below the fixed version 1.1.0",
            observedAt: "2027-01-01T00:00:02.000Z",
            sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-active-0001",
            advisoryUrl: "https://osv.dev/vulnerability/GHSA-active-0001",
            querySourceUrl: "https://api.osv.dev/v1/querybatch",
          },
        ]);

        const rendered = renderReport(enriched);
        expect(rendered).toContain("Vulnerabilities (1)");
        expect(rendered).toContain("foo@1.0.0 · GHSA-active-0001 · CVE-2026-0002 · Active issue");
        expect(rendered).toContain("match: matched SEMVER range (introduced 0, fixed 1.1.0)");
        expect(rendered).toContain(
          "remediation: range < 1.1.0 · installed 1.0.0 · patched >= 1.1.0 · latest 1.0.0 (below patch)",
        );
        expect(rendered).toContain("path: . -> foo@1.0.0 (production ^1.0.0)");
        expect(rendered).toContain(
          "upgrade: upgrade foo from 1.0.0 to >= 1.1.0 in package.json (declared ^1.0.0)",
        );
        expect(rendered).toContain("https://osv.dev/vulnerability/GHSA-active-0001");
        expect(rendered).toContain("observed 2027-01-01T00:00:02.000Z");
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
