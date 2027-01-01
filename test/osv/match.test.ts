import { describe, expect, test } from "bun:test";
import { matchOsvVulnerability, type OsvVulnerability } from "../../src/osv/match.ts";

function vuln(affected: OsvVulnerability["affected"], extra: Record<string, unknown> = {}) {
  return { id: "OSV-TEST-1", affected, ...extra } satisfies OsvVulnerability;
}

function semverRange(ecosystem: string, name: string, events: Array<Record<string, string>>) {
  return {
    package: { ecosystem, name },
    ranges: [{ type: "SEMVER", events }],
  };
}

describe("matchOsvVulnerability", () => {
  test("matches introduced and fixed boundaries with exclusive fixed", () => {
    const record = vuln([
      semverRange("npm", "lodash", [{ introduced: "4.0.0" }, { fixed: "4.17.21" }]),
    ]);
    expect(matchOsvVulnerability("npm", "lodash", "4.0.0", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "lodash", "4.17.20", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "lodash", "4.17.21", record)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "lodash", "3.9.9", record)).toHaveLength(0);
  });

  test("matches last_affected inclusively", () => {
    const record = vuln([
      semverRange("npm", "pkg", [{ introduced: "1.0.0" }, { last_affected: "1.2.3" }]),
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.2.3", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "1.2.4", record)).toHaveLength(0);
  });

  test("treats introduced 0 as before all versions including prereleases", () => {
    const record = vuln([semverRange("npm", "pkg", [{ introduced: "0" }, { fixed: "1.0.0" }])]);
    expect(matchOsvVulnerability("npm", "pkg", "0.0.0-alpha.1", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "0.1.0", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0", record)).toHaveLength(0);
  });

  test("handles prerelease precedence and build metadata", () => {
    const record = vuln([
      semverRange("npm", "pkg", [{ introduced: "1.0.0-beta.1" }, { fixed: "1.0.0-beta.3" }]),
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0-beta.2", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0-beta.3", record)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0-beta.2+build.5", record)).toHaveLength(1);
  });

  test("handles multiple ranges and only matches the exact package", () => {
    const record = vuln([
      semverRange("npm", "lodash-es", [{ introduced: "4.0.0" }, { fixed: "4.17.21" }]),
      semverRange("npm", "lodash", [{ introduced: "10.0.0" }, { fixed: "10.2.3" }]),
      semverRange("npm", "lodash", [{ introduced: "9.0.0" }, { fixed: "9.0.7" }]),
    ]);
    expect(matchOsvVulnerability("npm", "lodash", "9.0.5", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "lodash", "10.2.2", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "lodash", "10.2.3", record)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "lodash-es", "4.17.20", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "lodash", "4.17.20", record)).toHaveLength(0);
  });

  test("matches explicit affected versions", () => {
    const record = vuln([
      { package: { ecosystem: "npm", name: "pkg" }, versions: ["1.0.1", "weird-tag"] },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.1", record)).toEqual([
      {
        kind: "version-list",
        matchedVersion: "1.0.1",
        explanation: "version 1.0.1 is listed in affected.versions",
      },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "weird-tag", record)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.2", record)).toHaveLength(0);
  });

  test("matches wildcard package and npm ECOSYSTEM ranges", () => {
    const record = vuln([
      {
        package: { ecosystem: "npm", name: "*" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }] }],
      },
    ]);
    const evidence = matchOsvVulnerability("npm", "anything", "1.5.0", record);
    expect(evidence).toHaveLength(1);
    expect(evidence[0]?.explanation).toContain("ECOSYSTEM (npm SemVer ordering)");
  });

  test("skips GIT ranges and other ecosystems", () => {
    const record = vuln([
      {
        package: { ecosystem: "npm", name: "pkg" },
        ranges: [{ type: "GIT", repo: "https://example.test/repo", events: [{ introduced: "0" }] }],
      },
      {
        package: { ecosystem: "PyPI", name: "pkg" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
      },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", record)).toHaveLength(0);
  });

  test("enforces limit boundaries and wildcard limits", () => {
    const withLimit = vuln([
      {
        package: { ecosystem: "npm", name: "pkg" },
        ranges: [
          {
            type: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }, { limit: "1.5.0" }],
          },
        ],
      },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.4.9", withLimit)).toHaveLength(1);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", withLimit)).toHaveLength(0);

    const withWildcard = vuln([
      {
        package: { ecosystem: "npm", name: "pkg" },
        ranges: [
          {
            type: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }, { limit: "*" }],
          },
        ],
      },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", withWildcard)).toHaveLength(1);
  });

  test("sorts out-of-order events and applies introduced before fixed at equal versions", () => {
    const reversed = vuln([
      semverRange("npm", "pkg", [{ fixed: "2.0.0" }, { introduced: "1.0.0" }]),
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", reversed)).toHaveLength(1);

    const equalBoundary = vuln([
      semverRange("npm", "pkg", [{ fixed: "1.0.0" }, { introduced: "1.0.0" }, { fixed: "2.0.0" }]),
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0", equalBoundary)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", equalBoundary)).toHaveLength(0);
  });

  test("ignores withdrawn and malformed records", () => {
    const withdrawn = vuln([semverRange("npm", "pkg", [{ introduced: "0" }, { fixed: "2.0.0" }])], {
      withdrawn: "2026-01-01T00:00:00Z",
    });
    expect(matchOsvVulnerability("npm", "pkg", "1.0.0", withdrawn)).toHaveLength(0);

    const malformed = vuln([
      {
        package: { ecosystem: "npm", name: "pkg" },
        ranges: [
          { type: "SEMVER", events: [{ introduced: "1.0.0", fixed: "2.0.0" }] },
          { type: "SEMVER", events: [{ introduced: "not-a-version" }] },
          { type: "SEMVER", events: [] },
        ],
      },
    ]);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", malformed)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "pkg", "not-semver", withdrawn)).toHaveLength(0);
    expect(matchOsvVulnerability("npm", "pkg", "1.5.0", { id: "bad" })).toHaveLength(0);
  });
});
