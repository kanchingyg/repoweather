import { describe, expect, test } from "bun:test";
import { openStore } from "../../src/db/store.ts";
import { parseBunLock } from "../../src/lockfiles/bun.ts";
import { DEMO_LOCK } from "../helpers.ts";

describe("Store", () => {
  test("persists a full scan and appends history without overwriting", () => {
    const store = openStore(":memory:");
    try {
      const graph = parseBunLock(DEMO_LOCK);
      const base = {
        rootPath: "/tmp/demo",
        projectName: "demo",
        ecosystem: "npm",
        scannedAt: "2027-01-01T00:00:00.000Z",
        lockfilePath: "bun.lock",
        lockfileVersion: 2,
        lockfileSha256: "a".repeat(64),
        manifestSha256: "b".repeat(64),
        graph,
      };

      const first = store.saveScan(base);
      expect(first.id).toBe(1);
      expect(first.projectEcosystem).toBe("npm");
      expect(first.packageCount).toBe(3);
      expect(first.edgeCount).toBe(3);
      expect(first.unresolvedEdgeCount).toBe(0);

      const packages = store.getPackages(first.id);
      expect(packages.map((pkg) => [pkg.name, pkg.version])).toEqual([
        ["bar", "2.0.0"],
        ["foo", "1.0.0"],
        ["shared", "2.0.0"],
      ]);
      expect(packages.find((pkg) => pkg.name === "foo")?.direct).toBe(true);
      expect(packages.find((pkg) => pkg.name === "shared")?.direct).toBe(false);
      expect(store.getEdges(first.id)).toHaveLength(3);

      const second = store.saveScan({ ...base, scannedAt: "2027-01-02T00:00:00.000Z" });
      expect(second.id).toBe(2);
      expect(store.getScan(first.id)?.scannedAt).toBe("2027-01-01T00:00:00.000Z");
      expect(store.getLatestScan()?.id).toBe(2);
      expect(store.getPreviousScan(second.projectId, second.id)?.id).toBe(1);
      expect(store.getPackages(first.id)).toHaveLength(3);
    } finally {
      store.close();
    }
  });

  test("appends package and repository observations and reads the latest", () => {
    const store = openStore(":memory:");
    try {
      const packageInput = {
        ecosystem: "npm",
        name: "foo",
        observedAt: "2027-01-01T00:00:00.000Z",
        found: true,
        repositoryUrl: "https://github.com/acme/foo",
        licenses: "MIT",
        latestReleaseVersion: "1.0.0",
        latestReleasePublishedAt: null,
        firstReleasePublishedAt: null,
        dependentReposCount: 10,
        dependentPackagesCount: 2,
        downloads: 100,
        status: "active",
        sourceUrl: "https://packages.ecosyste.ms/api/v1/packages/lookup?ecosystem=npm&name=foo",
        rawJson: "{}",
      };
      store.insertPackageObservation(packageInput);
      store.insertPackageObservation({ ...packageInput, licenses: "Apache-2.0" });

      const count = store.db
        .query<{ count: number }, []>("SELECT COUNT(*) AS count FROM package_observations")
        .get();
      expect(count?.count).toBe(2);
      expect(store.getLatestPackageObservation("npm", "foo")?.licenses).toBe("Apache-2.0");

      const repoInput = {
        host: "github.com",
        fullName: "acme/foo",
        observedAt: "2027-01-01T00:00:00.000Z",
        found: true,
        archived: false,
        fork: false,
        pushedAt: "2026-12-20T00:00:00.000Z",
        stargazersCount: 5,
        forksCount: 1,
        openIssuesCount: 2,
        subscribersCount: 1,
        tagsCount: 3,
        latestTagPublishedAt: null,
        language: "TypeScript",
        license: "MIT",
        sourceUrl: "https://repos.ecosyste.ms/api/v1/repositories/lookup?url=x",
        rawJson: "{}",
      };
      store.insertRepoObservation(repoInput);
      store.insertRepoObservation({ ...repoInput, archived: true });

      const repo = store.getLatestRepoObservation("github.com", "acme/foo");
      expect(repo?.archived).toBe(true);
      expect(repo?.stargazersCount).toBe(5);
      const repoCount = store.db
        .query<{ count: number }, []>("SELECT COUNT(*) AS count FROM repo_observations")
        .get();
      expect(repoCount?.count).toBe(2);
    } finally {
      store.close();
    }
  });
});
