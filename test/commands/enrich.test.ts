import { describe, expect, test } from "bun:test";
import { formatEnrichSummary, runEnrich } from "../../src/commands/enrich.ts";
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
    if (url.pathname.endsWith("/querybatch")) {
      return Response.json({ results: [{ vulns: [] }, { vulns: [] }, { vulns: [] }] });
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
      expect(first.vulnerabilities).toEqual({
        queried: 3,
        matches: 0,
        vulnerablePackages: 0,
        indeterminate: 0,
        errors: 0,
      });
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

  test("records OSV matches with local evidence and skips withdrawn or mismatched records", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const requests: Array<{ method: string; url: string; body: unknown }> = [];
      const records: Record<string, unknown> = {
        "GHSA-foo-0001": {
          id: "GHSA-foo-0001",
          modified: "2026-12-01T00:00:00.000Z",
          summary: "Foo issue",
          aliases: ["CVE-2026-0001"],
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N" }],
          affected: [
            {
              package: { ecosystem: "npm", name: "foo" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.1.0" }] }],
            },
          ],
        },
        "GHSA-foo-0002": {
          id: "GHSA-foo-0002",
          modified: "2026-12-01T00:00:00.000Z",
          withdrawn: "2026-12-15T00:00:00.000Z",
          affected: [
            {
              package: { ecosystem: "npm", name: "foo" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }],
            },
          ],
        },
        "GHSA-bar-0001": {
          id: "GHSA-bar-0001",
          modified: "2026-12-01T00:00:00.000Z",
          affected: [
            {
              package: { ecosystem: "npm", name: "bar" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "2.0.0" }] }],
            },
          ],
        },
      };
      const fetch: FetchLike = async (input, init) => {
        const url = new URL(String(input));
        requests.push({
          method: init?.method ?? "GET",
          url: url.pathname,
          body: typeof init?.body === "string" ? JSON.parse(init.body) : null,
        });
        if (url.pathname.endsWith("/packages/lookup")) {
          return new Response("not found", { status: 404 });
        }
        if (url.pathname.endsWith("/querybatch")) {
          return Response.json({
            results: [
              { vulns: [] },
              {
                vulns: [
                  { id: "GHSA-foo-0001", modified: "2026-12-01T00:00:00.000Z" },
                  { id: "GHSA-foo-0002", modified: "2026-12-01T00:00:00.000Z" },
                ],
              },
              {
                vulns: [
                  { id: "GHSA-foo-0001", modified: "2026-12-01T00:00:00.000Z" },
                  { id: "GHSA-bar-0001", modified: "2026-12-01T00:00:00.000Z" },
                ],
              },
            ],
          });
        }
        const match = url.pathname.match(/\/vulns\/([^/]+)$/);
        if (match?.[1]) {
          const record = records[decodeURIComponent(match[1])];
          if (record) return Response.json(record);
        }
        return new Response("unexpected", { status: 500 });
      };
      const client = new HttpClient({
        fetch,
        attempts: 1,
        osvBase: "https://osv.example.test/v1",
      });
      let tick = 0;
      const now = () => `2027-01-01T00:00:0${++tick}.000Z`;

      const result = await runEnrich({ dbPath: project.dbPath, client, now });
      expect(result.packages).toEqual({ queried: 3, found: 0, missing: 3, errors: 0 });
      expect(result.vulnerabilities).toEqual({
        queried: 3,
        matches: 1,
        vulnerablePackages: 1,
        indeterminate: 0,
        errors: 0,
      });
      expect(result.errors).toEqual([]);

      const batchRequest = requests.find((request) => request.url.endsWith("/querybatch"));
      expect(batchRequest?.body).toEqual({
        queries: [
          { package: { ecosystem: "npm", name: "bar" }, version: "2.0.0" },
          { package: { ecosystem: "npm", name: "foo" }, version: "1.0.0" },
          { package: { ecosystem: "npm", name: "shared" }, version: "2.0.0" },
        ],
      });

      const store = openStore(project.dbPath);
      try {
        const foo = store.getLatestVulnerabilityQuery("npm", "foo", "1.0.0");
        expect(foo?.status).toBe("ok");
        expect(foo?.matches).toHaveLength(1);
        expect(foo?.matches[0]).toMatchObject({
          osvId: "GHSA-foo-0001",
          sourceUrl: "https://osv.example.test/v1/vulns/GHSA-foo-0001",
        });
        expect(foo?.matches[0]?.record).toMatchObject({
          summary: "Foo issue",
          aliases: ["CVE-2026-0001"],
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N" }],
        });
        expect(JSON.parse(foo?.matches[0]?.evidenceJson ?? "null")).toEqual([
          {
            kind: "range",
            rangeType: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "1.1.0" }],
            explanation: "matched SEMVER range (introduced 1.0.0, fixed 1.1.0)",
          },
        ]);
        const shared = store.getLatestVulnerabilityQuery("npm", "shared", "2.0.0");
        expect(shared?.status).toBe("ok");
        expect(shared?.matches).toEqual([]);
        const rawCount = store.db
          .query<{ count: number }, []>("SELECT COUNT(*) AS count FROM vulnerability_records")
          .get();
        expect(rawCount?.count).toBe(3);
        const detailRequests = requests
          .filter((request) => request.url.includes("/vulns/"))
          .map((request) => request.url);
        expect(detailRequests).toHaveLength(3);
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("counts unsupported OSV ranges as indeterminate without storing a match", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const client = new HttpClient({
        attempts: 1,
        fetch: async (input) => {
          const url = new URL(String(input));
          if (url.pathname.endsWith("/packages/lookup")) {
            return new Response("not found", { status: 404 });
          }
          if (url.pathname.endsWith("/querybatch")) {
            return Response.json({
              results: [
                { vulns: [] },
                { vulns: [{ id: "GHSA-git-only", modified: "2026-12-01T00:00:00.000Z" }] },
                { vulns: [] },
              ],
            });
          }
          if (url.pathname.endsWith("/vulns/GHSA-git-only")) {
            return Response.json({
              id: "GHSA-git-only",
              modified: "2026-12-01T00:00:00.000Z",
              affected: [
                {
                  package: { ecosystem: "npm", name: "foo" },
                  ranges: [
                    {
                      type: "GIT",
                      repo: "https://example.test/foo.git",
                      events: [{ introduced: "0" }, { fixed: "abc123" }],
                    },
                  ],
                },
              ],
            });
          }
          return new Response("unexpected", { status: 500 });
        },
      });

      const result = await runEnrich({ dbPath: project.dbPath, client });
      expect(result.vulnerabilities).toEqual({
        queried: 3,
        matches: 0,
        vulnerablePackages: 0,
        indeterminate: 1,
        errors: 0,
      });
      expect(result.errors).toEqual([]);
      expect(formatEnrichSummary(result)).toContain("1 indeterminate, 0 errors");

      const store = openStore(project.dbPath);
      try {
        const foo = store.getLatestVulnerabilityQuery("npm", "foo", "1.0.0");
        expect(foo).toMatchObject({ status: "ok", matches: [] });
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("isolates OSV detail-fetch failures to the affected package query", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const client = new HttpClient({
        attempts: 1,
        sleep: async () => {},
        fetch: async (input) => {
          const url = new URL(String(input));
          if (url.pathname.endsWith("/packages/lookup")) {
            return new Response("not found", { status: 404 });
          }
          if (url.pathname.endsWith("/querybatch")) {
            return Response.json({
              results: [
                { vulns: [] },
                { vulns: [{ id: "GHSA-broken", modified: "2026-12-01T00:00:00.000Z" }] },
                { vulns: [] },
              ],
            });
          }
          if (url.pathname.endsWith("/vulns/GHSA-broken")) {
            return new Response("broken", { status: 500 });
          }
          return new Response("unexpected", { status: 500 });
        },
      });
      const result = await runEnrich({ dbPath: project.dbPath, client });
      expect(result.packages).toEqual({ queried: 3, found: 0, missing: 3, errors: 0 });
      expect(result.vulnerabilities).toEqual({
        queried: 3,
        matches: 0,
        vulnerablePackages: 0,
        indeterminate: 0,
        errors: 1,
      });
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0]).toContain("vulnerability npm/foo@1.0.0");
      expect(result.errors[0]).toContain("HTTP 500");

      const store = openStore(project.dbPath);
      try {
        const foo = store.getLatestVulnerabilityQuery("npm", "foo", "1.0.0");
        expect(foo).toMatchObject({ status: "error", matches: [] });
        expect(foo?.error).toContain("HTTP 500");
        expect(store.getLatestVulnerabilityQuery("npm", "bar", "2.0.0")?.status).toBe("ok");
        expect(store.getLatestVulnerabilityQuery("npm", "shared", "2.0.0")?.status).toBe("ok");
        const run = store.db
          .query<{ package_count: number; repo_count: number }, []>(
            "SELECT package_count, repo_count FROM enrichment_runs ORDER BY id DESC LIMIT 1",
          )
          .get();
        expect(run).toEqual({ package_count: 3, repo_count: 0 });
      } finally {
        store.close();
      }
    } finally {
      project.cleanup();
    }
  });

  test("isolates OSV batch failures and still records package enrichment", async () => {
    const project = makeProject();
    try {
      await runScan(project.root, { dbPath: project.dbPath, now: "2027-01-01T00:00:00.000Z" });
      const client = new HttpClient({
        attempts: 1,
        sleep: async () => {},
        fetch: async (input) => {
          const url = new URL(String(input));
          if (url.pathname.endsWith("/packages/lookup")) {
            return new Response("not found", { status: 404 });
          }
          return new Response("osv down", { status: 503 });
        },
      });
      const result = await runEnrich({ dbPath: project.dbPath, client });
      expect(result.packages).toEqual({ queried: 3, found: 0, missing: 3, errors: 0 });
      expect(result.vulnerabilities).toEqual({
        queried: 3,
        matches: 0,
        vulnerablePackages: 0,
        indeterminate: 0,
        errors: 3,
      });
      expect(result.errors).toHaveLength(3);
      expect(result.errors.every((error) => error.includes("HTTP 503"))).toBe(true);

      const store = openStore(project.dbPath);
      try {
        const rows = store.db
          .query<{ status: string; error: string | null }, []>(
            "SELECT status, error FROM vulnerability_queries ORDER BY id",
          )
          .all();
        expect(rows).toHaveLength(3);
        expect(rows.every((row) => row.status === "error")).toBe(true);
        expect(rows.every((row) => row.error?.includes("HTTP 503"))).toBe(true);
        expect(store.db.query("SELECT COUNT(*) AS count FROM enrichment_runs").get()).toEqual({
          count: 1,
        });
      } finally {
        store.close();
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
          if (url.pathname.endsWith("/querybatch")) {
            return Response.json({ results: [{ vulns: [] }, { vulns: [] }, { vulns: [] }] });
          }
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
