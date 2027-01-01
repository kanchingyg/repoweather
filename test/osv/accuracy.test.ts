import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  describeVulnerableRange,
  evaluateOsvVulnerability,
  type OsvVerdict,
  type OsvVulnerability,
  patchedVersionFromEvidence,
} from "../../src/osv/match.ts";

interface AccuracyCase {
  id: string;
  category: "vulnerable" | "patched" | "unaffected" | "withdrawn" | "ambiguous";
  ecosystem: string;
  package: string;
  version: string;
  expected: OsvVerdict;
  advisory: OsvVulnerability;
}

const fixture = JSON.parse(
  readFileSync(join(import.meta.dir, "../fixtures/osv-accuracy.json"), "utf8"),
) as { cases: AccuracyCase[] };

const expectedRemediation: Record<string, { patchedVersion: string | null; range: string }> = {
  "vulnerable-range-basic": { patchedVersion: "4.17.21", range: "< 4.17.21" },
  "vulnerable-introduced-boundary": { patchedVersion: "1.1.0", range: ">= 1.0.0 < 1.1.0" },
  "vulnerable-last-affected-boundary": { patchedVersion: null, range: ">= 1.0.0 <= 1.2.3" },
  "vulnerable-prerelease": {
    patchedVersion: "1.0.0-beta.3",
    range: ">= 1.0.0-beta.1 < 1.0.0-beta.3",
  },
  "vulnerable-multiple-ranges": { patchedVersion: "2.5.0", range: ">= 2.0.0 < 2.5.0" },
  "vulnerable-explicit-version": { patchedVersion: null, range: "affected version weird-tag" },
  "vulnerable-wildcard-package": { patchedVersion: "2.0.0", range: ">= 1.0.0 < 2.0.0" },
  "vulnerable-limit-inside": { patchedVersion: "2.0.0", range: ">= 1.0.0 < 1.5.0" },
};

describe("OSV finding accuracy fixtures", () => {
  test("matches expected verdicts with zero false positives and false negatives", () => {
    const cases = fixture.cases;
    const categories = new Set(cases.map((item) => item.category));
    expect(categories).toEqual(
      new Set(["vulnerable", "patched", "unaffected", "withdrawn", "ambiguous"]),
    );

    const falsePositives: string[] = [];
    const falseNegatives: string[] = [];
    const indeterminateDetected: string[] = [];
    const indeterminateMissed: string[] = [];
    let truePositives = 0;
    let trueNegatives = 0;

    for (const item of cases) {
      const result = evaluateOsvVulnerability(
        item.ecosystem,
        item.package,
        item.version,
        item.advisory,
      );
      expect(result.verdict, item.id).toBe(item.expected);
      if (item.expected === "vulnerable") {
        expect(result.evidence.length, item.id).toBeGreaterThan(0);
      }
      if (item.expected === "indeterminate") {
        expect(result.reason, item.id).not.toBeNull();
      }
      const expected = expectedRemediation[item.id];
      if (expected) {
        expect(patchedVersionFromEvidence(item.version, result.evidence), item.id).toBe(
          expected.patchedVersion,
        );
        expect(describeVulnerableRange(item.version, result.evidence), item.id).toBe(
          expected.range,
        );
      } else {
        expect(patchedVersionFromEvidence(item.version, result.evidence), item.id).toBeNull();
        expect(describeVulnerableRange(item.version, result.evidence), item.id).toBeNull();
      }

      const predictedVulnerable = result.verdict === "vulnerable";
      if (predictedVulnerable && item.expected !== "vulnerable") {
        falsePositives.push(item.id);
      }
      if (!predictedVulnerable && item.expected === "vulnerable") {
        falseNegatives.push(item.id);
      }
      if (item.expected === "indeterminate") {
        if (result.verdict === "indeterminate") indeterminateDetected.push(item.id);
        else indeterminateMissed.push(item.id);
      } else if (item.expected === "vulnerable" && predictedVulnerable) {
        truePositives++;
      } else if (item.expected === "not_vulnerable" && !predictedVulnerable) {
        trueNegatives++;
      }
    }

    const determinate = cases.filter((item) => item.expected !== "indeterminate");
    const accuracy = (truePositives + trueNegatives) / determinate.length;
    expect({
      total: cases.length,
      determinate: determinate.length,
      ambiguous: indeterminateDetected.length,
      falsePositives,
      falseNegatives,
      indeterminateMissed,
      accuracy,
    }).toEqual({
      total: 23,
      determinate: 17,
      ambiguous: 6,
      falsePositives: [],
      falseNegatives: [],
      indeterminateMissed: [],
      accuracy: 1,
    });
  });
});
