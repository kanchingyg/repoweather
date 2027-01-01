import { describe, expect, test } from "bun:test";
import { HttpClient, USER_AGENT } from "../../src/enrich/client.ts";

describe("HttpClient", () => {
  test("retries 429 with Retry-After and sends a descriptive User-Agent", async () => {
    const calls: Array<{ url: string; userAgent: string | null }> = [];
    const waits: number[] = [];
    let attempt = 0;

    const client = new HttpClient({
      attempts: 3,
      retryBaseMs: 10,
      sleep: async (ms) => {
        waits.push(ms);
      },
      fetch: async (input, init) => {
        calls.push({
          url: String(input),
          userAgent: new Headers(init?.headers).get("user-agent"),
        });
        attempt++;
        if (attempt === 1) {
          return new Response("slow down", {
            status: 429,
            headers: { "retry-after": "2" },
          });
        }
        return Response.json({ ok: true });
      },
    });

    const result = await client.getJson("https://example.test/data");
    expect(result.status).toBe(200);
    expect(result.json).toEqual({ ok: true });
    expect(calls).toHaveLength(2);
    expect(calls.every((call) => call.userAgent === USER_AGENT)).toBe(true);
    expect(waits).toEqual([2000]);
  });

  test("treats 404 as a non-retryable response", async () => {
    let calls = 0;
    const client = new HttpClient({
      attempts: 3,
      sleep: async () => {},
      fetch: async () => {
        calls++;
        return new Response("missing", { status: 404 });
      },
    });
    const result = await client.getJson("https://example.test/missing");
    expect(result.status).toBe(404);
    expect(calls).toBe(1);
  });

  test("gives up after configured attempts on 5xx", async () => {
    let calls = 0;
    const client = new HttpClient({
      attempts: 2,
      sleep: async () => {},
      fetch: async () => {
        calls++;
        return new Response("down", { status: 503 });
      },
    });
    await expect(client.getJson("https://example.test/down")).rejects.toThrow("HTTP 503");
    expect(calls).toBe(2);
  });

  test("posts JSON with content type and user agent", async () => {
    const captured: { method?: string; headers?: Headers; body?: string } = {};
    const client = new HttpClient({
      attempts: 1,
      fetch: async (_input, init) => {
        captured.method = init?.method;
        captured.headers = new Headers(init?.headers);
        captured.body = typeof init?.body === "string" ? init.body : undefined;
        return Response.json({ ok: true });
      },
    });
    const result = await client.postJson("https://example.test/query", { queries: [] });
    expect(result.json).toEqual({ ok: true });
    expect(captured.method).toBe("POST");
    expect(captured.headers?.get("content-type")).toBe("application/json");
    expect(captured.headers?.get("user-agent")).toBe(USER_AGENT);
    expect(captured.body).toBe(JSON.stringify({ queries: [] }));
  });
});
