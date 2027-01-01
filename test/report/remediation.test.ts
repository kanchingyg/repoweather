import { describe, expect, test } from "bun:test";
import { runScan } from "../../src/commands/scan.ts";
import { openStore } from "../../src/db/store.ts";
import type { VersionMatchEvidence } from "../../src/osv/match.ts";
import { buildReport } from "../../src/report/build.ts";
import { describeUpgrade, findDependencyPaths } from "../../src/report/remediation.ts";
import { renderReport } from "../../src/report/render.ts";
import { makeProject } from "../helpers.ts";

describe("findDependencyPaths", () => {
  test("returns shortest direct and transitive paths with multiple roots and cycles", async () => {
    const project = makeProject(`{
      "lockfileVersion": 2,
      "workspaces": {
        "": {
          "name": "demo",
          "dependencies": { "foo": "^1.0.0", "baz": "^1.0.0" },
        },
      },
      "packages": {
        "foo": ["foo@1.0.0", "", { "dependencies": { "shared": "^2.0.0" } }, "sha512-foo"],
        "baz": ["baz@1.0.0", "", { "dependencies": { "foo": "~1.0.0" } }, "sha512-baz"],
        "shared": ["shared@2.0.0", "", { "dependencies": { "foo": "^1.0.0" } }, "sha512-shared"],
      },
    }
    `);
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const store = openStore(project.dbPath);
      try {
        const scan = store.getLatestScan();
        if (!scan) throw new Error("missing scan");
        const edges = store.getEdges(scan.id);
        const packages = store.getPackages(scan.id);

        const sharedPaths = findDependencyPaths(edges, packages, "shared");
        expect(
          sharedPaths.map((path) => ({
            direct: path.direct,
            steps: path.steps.map((step) => `${step.name}@${step.version} ${step.declaredRange}`),
          })),
        ).toEqual([
          {
            direct: false,
            steps: ["baz@1.0.0 ^1.0.0", "foo@1.0.0 ~1.0.0", "shared@2.0.0 ^2.0.0"],
          },
          {
            direct: false,
            steps: ["foo@1.0.0 ^1.0.0", "shared@2.0.0 ^2.0.0"],
          },
        ]);

        const fooPaths = findDependencyPaths(edges, packages, "foo");
        expect(fooPaths.map((path) => path.direct)).toEqual([true, false]);
        expect(fooPaths[1]?.steps.map((step) => step.name)).toEqual(["baz", "foo"]);
        expect(findDependencyPaths(edges, packages, "missing")).toEqual([]);
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });
});

describe("describeUpgrade", () => {
  test("explains direct, transitive, platform, and no-fix cases deterministically", () => {
    const direct = describeUpgrade({
      name: "foo",
      installedVersion: "1.0.0",
      platformStatus: "applicable",
      platformReasons: [],
      patchedVersion: "1.1.0",
      latestVersion: "1.2.0",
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
    });
    expect(direct).toEqual({
      latestSatisfiesPatch: true,
      upgrade:
        "upgrade foo from 1.0.0 to >= 1.1.0 in package.json (declared ^1.0.0); latest published 1.2.0 satisfies the fix",
    });

    const transitive = describeUpgrade({
      name: "shared",
      installedVersion: "2.0.0",
      platformStatus: "incompatible",
      platformReasons: ["os: host darwin not in [linux]"],
      patchedVersion: "2.1.0",
      latestVersion: "2.0.0",
      paths: [
        {
          workspace: "",
          direct: false,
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
            {
              kind: "package",
              key: "shared",
              name: "shared",
              version: "2.0.0",
              declaredRange: "^2.0.0",
              type: "production",
              optional: false,
            },
          ],
        },
      ],
    });
    expect(transitive).toEqual({
      latestSatisfiesPatch: false,
      upgrade:
        "not applicable on this host (os: host darwin not in [linux]); upgrade only for target platforms; transitive via foo; upgrade the parent or add an override so shared resolves to >= 2.1.0; latest published 2.0.0 is below the fixed version 2.1.0",
    });

    expect(
      describeUpgrade({
        name: "pkg",
        installedVersion: "1.0.0",
        platformStatus: "unknown",
        platformReasons: ["libc: host value unknown; package allows [glibc]"],
        patchedVersion: null,
        latestVersion: "1.2.3",
        paths: [],
      }),
    ).toEqual({
      latestSatisfiesPatch: null,
      upgrade:
        "host applicability unknown (libc: host value unknown; package allows [glibc]); verify platform before upgrading; no fixed version found in matched OSV range; remove or replace pkg; latest published is 1.2.3",
    });
  });
});

describe("buildReport remediation", () => {
  test("attaches transitive path, patched version, and upgrade implication to findings", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const store = openStore(project.dbPath);
      try {
        store.insertPackageObservation({
          ecosystem: "npm",
          name: "shared",
          observedAt: "2027-01-01T00:00:00.000Z",
          found: true,
          repositoryUrl: null,
          licenses: "ISC",
          latestReleaseVersion: "2.1.0",
          latestReleasePublishedAt: null,
          firstReleasePublishedAt: null,
          dependentReposCount: null,
          dependentPackagesCount: null,
          downloads: null,
          status: "active",
          sourceUrl: "https://packages.example.test/lookup",
          rawJson: "{}",
        });
        const recordId = store.insertVulnerabilityRecord({
          osvId: "GHSA-shared-0001",
          observedAt: "2027-01-01T00:00:00.000Z",
          modified: "2026-12-01T00:00:00.000Z",
          withdrawnAt: null,
          summary: "Shared issue",
          aliases: [],
          severity: [],
          sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-shared-0001",
          rawJson: "{}",
        });
        const evidence: VersionMatchEvidence[] = [
          {
            kind: "range",
            rangeType: "SEMVER",
            events: [{ introduced: "2.0.0" }, { fixed: "2.1.0" }],
            explanation: "matched SEMVER range (introduced 2.0.0, fixed 2.1.0)",
          },
        ];
        store.insertVulnerabilityQuery({
          ecosystem: "npm",
          name: "shared",
          version: "2.0.0",
          observedAt: "2027-01-01T00:00:00.000Z",
          status: "ok",
          sourceUrl: "https://api.osv.dev/v1/querybatch",
          responseJson: "{}",
          error: null,
          matches: [
            {
              vulnerabilityRecordId: recordId,
              osvId: "GHSA-shared-0001",
              evidence,
              sourceUrl: "https://api.osv.dev/v1/vulns/GHSA-shared-0001",
            },
          ],
        });

        const report = buildReport(store, new Date("2027-01-01T00:00:00.000Z"), {
          os: "darwin",
          cpu: "x64",
          libc: null,
        });
        const finding = report.findings.vulnerabilities[0];
        expect(finding).toMatchObject({
          osvId: "GHSA-shared-0001",
          name: "shared",
          version: "2.0.0",
          vulnerableRange: ">= 2.0.0 < 2.1.0",
          patchedVersion: "2.1.0",
          latestVersion: "2.1.0",
          latestSatisfiesPatch: true,
          upgrade:
            "transitive via foo; upgrade the parent or add an override so shared resolves to >= 2.1.0; latest published 2.1.0 satisfies the fix",
          paths: [
            {
              workspace: "",
              direct: false,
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
                {
                  kind: "package",
                  key: "shared",
                  name: "shared",
                  version: "2.0.0",
                  declaredRange: "^2.0.0",
                  type: "production",
                  optional: false,
                },
              ],
            },
          ],
        });

        const rendered = renderReport(report);
        expect(rendered).toContain(
          "remediation: range >= 2.0.0 < 2.1.0 · installed 2.0.0 · patched >= 2.1.0 · latest 2.1.0 (satisfies patch)",
        );
        expect(rendered).toContain(
          "path: . -> foo@1.0.0 (production ^1.0.0) -> shared@2.0.0 (production ^2.0.0)",
        );
        expect(rendered).toContain(
          "upgrade: transitive via foo; upgrade the parent or add an override so shared resolves to >= 2.1.0; latest published 2.1.0 satisfies the fix",
        );
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });
});
