import { describe, expect, test } from "bun:test";
import { type FetchLike, HttpClient } from "../../src/enrich/client.ts";
import { queryOsvBatch } from "../../src/osv/query.ts";
import { lookupOsvVulnerability, normalizeOsvRecord } from "../../src/osv/records.ts";

describe("queryOsvBatch", () => {
  test("batches queries, follows per-query pagination, and merges vuln references", async () => {
    const requests: Array<{ url: string; method: string; body: unknown }> = [];
    const fetch: FetchLike = async (input, init) => {
      requests.push({
        url: String(input),
        method: init?.method ?? "GET",
        body: typeof init?.body === "string" ? JSON.parse(init.body) : null,
      });
      if (requests.length === 1) {
        return Response.json({
          results: [
            {
              vulns: [{ id: "GHSA-1", modified: "2026-01-01T00:00:00Z" }],
              next_page_token: "page-1",
            },
            { vulns: [{ id: "GHSA-2" }] },
          ],
        });
      }
      return Response.json({
        results: [
          {
            vulns: [
              { id: "GHSA-3", modified: "2026-02-01T00:00:00Z" },
              { id: "GHSA-1", modified: "2026-03-01T00:00:00Z" },
            ],
          },
        ],
      });
    };
    const client = new HttpClient({
      fetch,
      attempts: 1,
      osvBase: "https://osv.example.test/v1/",
    });

    const results = await queryOsvBatch(client, [
      { ecosystem: "npm", name: "foo", version: "1.0.0" },
      { ecosystem: "npm", name: "bar", version: "2.0.0" },
    ]);

    expect(requests).toHaveLength(2);
    expect(requests[0]).toMatchObject({
      url: "https://osv.example.test/v1/querybatch",
      method: "POST",
    });
    expect(requests[0]?.body).toEqual({
      queries: [
        { package: { ecosystem: "npm", name: "foo" }, version: "1.0.0" },
        { package: { ecosystem: "npm", name: "bar" }, version: "2.0.0" },
      ],
    });
    expect(requests[1]?.body).toEqual({
      queries: [
        {
          package: { ecosystem: "npm", name: "foo" },
          version: "1.0.0",
          page_token: "page-1",
        },
      ],
    });
    expect(results).toHaveLength(2);
    expect(results[0]?.vulns).toEqual([
      { id: "GHSA-1", modified: "2026-03-01T00:00:00Z" },
      { id: "GHSA-3", modified: "2026-02-01T00:00:00Z" },
    ]);
    expect(results[1]?.vulns).toEqual([{ id: "GHSA-2", modified: null }]);
    expect(results[0]?.sourceUrl).toBe("https://osv.example.test/v1/querybatch");
    expect(JSON.parse(results[0]?.rawJson ?? "{}")).toEqual({
      vulns: results[0]?.vulns,
    });
  });

  test("returns no results for empty queries without calling fetch", async () => {
    let calls = 0;
    const client = new HttpClient({
      attempts: 1,
      fetch: async () => {
        calls++;
        return Response.json({ results: [] });
      },
    });
    expect(await queryOsvBatch(client, [])).toEqual([]);
    expect(calls).toBe(0);
  });

  test("surfaces malformed responses and HTTP errors", async () => {
    const malformed = new HttpClient({
      attempts: 1,
      osvBase: "https://osv.example.test/v1",
      fetch: async () => Response.json({ results: [] }),
    });
    await expect(
      queryOsvBatch(malformed, [{ ecosystem: "npm", name: "foo", version: "1.0.0" }]),
    ).rejects.toThrow("returned 0 results for 1 queries");

    const failing = new HttpClient({
      attempts: 1,
      osvBase: "https://osv.example.test/v1",
      fetch: async () => new Response("bad request", { status: 400 }),
    });
    await expect(
      queryOsvBatch(failing, [{ ecosystem: "npm", name: "foo", version: "1.0.0" }]),
    ).rejects.toThrow("HTTP 400");
  });
});

describe("lookupOsvVulnerability", () => {
  const record = {
    id: "GHSA-test-0001",
    modified: "2026-01-02T00:00:00Z",
    withdrawn: null,
    summary: "Test vulnerability",
    aliases: ["CVE-2026-0001"],
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: [],
  };

  test("normalizes record fields and preserves raw JSON and source URL", async () => {
    const client = new HttpClient({
      attempts: 1,
      osvBase: "https://osv.example.test/v1",
      fetch: async (input) => {
        expect(String(input)).toBe("https://osv.example.test/v1/vulns/GHSA-test-0001");
        return Response.json(record);
      },
    });
    const lookup = await lookupOsvVulnerability(client, "GHSA-test-0001");
    expect(lookup?.record).toEqual({
      osvId: "GHSA-test-0001",
      modified: "2026-01-02T00:00:00Z",
      withdrawnAt: null,
      summary: "Test vulnerability",
      aliases: ["CVE-2026-0001"],
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    });
    expect(lookup?.sourceUrl).toBe("https://osv.example.test/v1/vulns/GHSA-test-0001");
    expect(JSON.parse(lookup?.rawJson ?? "{}")).toEqual(record);
  });

  test("returns null on 404 and rejects malformed records", async () => {
    const missing = new HttpClient({
      attempts: 1,
      osvBase: "https://osv.example.test/v1",
      fetch: async () => new Response("not found", { status: 404 }),
    });
    expect(await lookupOsvVulnerability(missing, "GHSA-missing")).toBeNull();

    const malformed = new HttpClient({
      attempts: 1,
      osvBase: "https://osv.example.test/v1",
      fetch: async () => Response.json({ id: "GHSA-other" }),
    });
    await expect(lookupOsvVulnerability(malformed, "GHSA-test")).rejects.toThrow(
      "Malformed OSV record GHSA-test",
    );
    expect(normalizeOsvRecord({ id: "GHSA-test" }, "GHSA-other")).toBeNull();
    expect(normalizeOsvRecord(null, "GHSA-test")).toBeNull();
  });

  test("captures withdrawn timestamp and filters invalid alias/severity entries", () => {
    const normalized = normalizeOsvRecord(
      {
        id: "GHSA-test",
        withdrawn: "2026-02-01T00:00:00Z",
        aliases: ["CVE-1", 42],
        severity: [{ type: "CVSS_V3", score: "x" }, { type: "bad" }, null],
      },
      "GHSA-test",
    );
    expect(normalized?.record.withdrawnAt).toBe("2026-02-01T00:00:00Z");
    expect(normalized?.record.aliases).toEqual(["CVE-1"]);
    expect(normalized?.record.severity).toEqual([{ type: "CVSS_V3", score: "x" }]);
  });
});
