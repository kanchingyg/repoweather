import { describe, expect, test } from "bun:test";
import { runEnrich } from "../../src/commands/enrich.ts";
import { runScan } from "../../src/commands/scan.ts";
import { openStore } from "../../src/db/store.ts";
import { type FetchLike, HttpClient } from "../../src/enrich/client.ts";
import { makeProject } from "../helpers.ts";

function fixtureFetch(): FetchLike {
  return async (input) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith("/packages/lookup")) {
      const name = url.searchParams.get("name");
      if (name === "bar") return new Response("not found", { status: 404 });
      if (name === "foo") {
        return Response.json([
          {
            ecosystem: "npm",
            name: "foo",
            repository_url: "https://github.com/acme/foo",
            licenses: "MIT",
            latest_release_number: "1.5.0",
            latest_release_published_at: "2026-12-01T00:00:00.000Z",
            dependent_repos_count: 20,
            downloads: 1000,
            status: "active",
          },
        ]);
      }
      if (name === "shared") {
        return Response.json([
          {
            ecosystem: "npm",
            name: "shared",
            repository_url: null,
            licenses: "ISC",
            latest_release_number: "2.0.0",
          },
        ]);
      }
    }
    if (url.pathname.endsWith("/repositories/lookup")) {
      expect(url.searchParams.get("url")).toBe("https://github.com/acme/foo");
      return Response.json({
        full_name: "acme/foo",
        archived: false,
        fork: false,
        pushed_at: "2026-12-20T00:00:00.000Z",
        stargazers_count: 42,
        forks_count: 3,
        open_issues_count: 4,
        tags_count: 5,
        language: "TypeScript",
        license: "MIT",
      });
    }
    return new Response("unexpected", { status: 500 });
  };
}

describe("runEnrich", () => {
  test("normalizes package and repository responses and appends observations", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const client = new HttpClient({
        fetch: fixtureFetch(),
        attempts: 1,
        packagesBase: "https://packages.example.test/api/v1",
        reposBase: "https://repos.example.test/api/v1",
      });
      let tick = 0;
      const now = () => `2027-01-01T00:00:0${++tick}.000Z`;

      const first = await runEnrich({ dbPath: project.dbPath, client, now });
      expect(first.packages).toEqual({ queried: 3, found: 2, missing: 1, errors: 0 });
      expect(first.repositories).toEqual({ queried: 1, found: 1, missing: 0, errors: 0 });
      expect(first.errors).toEqual([]);

      const store = openStore(project.dbPath);
      try {
        const foo = store.getLatestPackageObservation("npm", "foo");
        expect(foo).toMatchObject({
          found: true,
          repositoryUrl: "https://github.com/acme/foo",
          licenses: "MIT",
          latestReleaseVersion: "1.5.0",
          downloads: 1000,
          sourceUrl: "https://packages.example.test/api/v1/packages/lookup?ecosystem=npm&name=foo",
        });
        const bar = store.getLatestPackageObservation("npm", "bar");
        expect(bar?.found).toBe(false);
        expect(bar?.sourceUrl).toBe(
          "https://packages.example.test/api/v1/packages/lookup?ecosystem=npm&name=bar",
        );
        const repo = store.getLatestRepoObservation("github.com", "acme/foo");
        expect(repo).toMatchObject({
          found: true,
          archived: false,
          stargazersCount: 42,
          license: "MIT",
          host: "github.com",
          fullName: "acme/foo",
        });
        const run = store.db
          .query<{ package_count: number; repo_count: number }, []>(
            "SELECT package_count, repo_count FROM enrichment_runs ORDER BY id DESC LIMIT 1",
          )
          .get();
        expect(run).toEqual({ package_count: 3, repo_count: 1 });
      } finally {
        store.close();
      }

      const second = await runEnrich({ dbPath: project.dbPath, client, now });
      expect(second.packages.found).toBe(2);

      const verify = openStore(project.dbPath);
      try {
        const counts = verify.db
          .query<{ packages: number; repos: number; runs: number }, []>(
            `SELECT
              (SELECT COUNT(*) FROM package_observations) AS packages,
              (SELECT COUNT(*) FROM repo_observations) AS repos,
              (SELECT COUNT(*) FROM enrichment_runs) AS runs`,
          )
          .get();
        expect(counts).toEqual({ packages: 6, repos: 2, runs: 2 });
      } finally {
        verify.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("isolates per-package errors and still records the run", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath });
      const client = new HttpClient({
        attempts: 1,
        sleep: async () => {},
        fetch: async (input) => {
          const url = new URL(String(input));
          if (url.searchParams.get("name") === "foo") {
            return new Response("boom", { status: 500 });
          }
          return new Response("not found", { status: 404 });
        },
      });
      const result = await runEnrich({ dbPath: project.dbPath, client });
      expect(result.packages).toEqual({ queried: 3, found: 0, missing: 2, errors: 1 });
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0]).toContain("package npm/foo");
      expect(result.errors[0]).toContain("HTTP 500");
    } finally {
      project.cleanup();
    }
  });
});
