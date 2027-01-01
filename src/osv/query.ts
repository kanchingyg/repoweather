import type { HttpClient } from "../enrich/client.ts";

type JsonObject = Record<string, unknown>;

export interface OsvQueryInput {
  ecosystem: string;
  name: string;
  version: string;
}

export interface OsvVulnRef {
  id: string;
  modified: string | null;
}

export interface OsvBatchQueryResult {
  query: OsvQueryInput;
  vulns: OsvVulnRef[];
  sourceUrl: string;
  rawJson: string;
}

const MAX_PAGES = 1000;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseVulnRefs(value: unknown): OsvVulnRef[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error("Invalid OSV querybatch vulns list");
  const refs: OsvVulnRef[] = [];
  for (const item of value) {
    if (!isObject(item)) throw new Error("Invalid OSV querybatch vuln entry");
    if (typeof item.id !== "string" || item.id.length === 0) {
      throw new Error("Invalid OSV querybatch vuln id");
    }
    refs.push({
      id: item.id,
      modified: typeof item.modified === "string" ? item.modified : null,
    });
  }
  return refs;
}

export function queryBatchUrl(client: HttpClient): string {
  return `${client.osvBase}/querybatch`;
}

export async function queryOsvBatch(
  client: HttpClient,
  queries: OsvQueryInput[],
): Promise<OsvBatchQueryResult[]> {
  if (queries.length === 0) return [];
  const sourceUrl = queryBatchUrl(client);
  const collected = queries.map(() => new Map<string, OsvVulnRef>());
  let pending = queries.map((query, index) => ({
    query,
    index,
    pageToken: undefined as string | undefined,
  }));
  let pages = 0;

  while (pending.length > 0) {
    pages++;
    if (pages > MAX_PAGES) {
      throw new Error(`OSV querybatch pagination exceeded ${MAX_PAGES} pages`);
    }
    const payload = {
      queries: pending.map(({ query, pageToken }) => ({
        package: { ecosystem: query.ecosystem, name: query.name },
        version: query.version,
        ...(pageToken ? { page_token: pageToken } : {}),
      })),
    };
    const response = await client.postJson(sourceUrl, payload);
    if (!isObject(response.json) || !Array.isArray(response.json.results)) {
      throw new Error(`Invalid OSV querybatch response from ${sourceUrl}`);
    }
    const results = response.json.results;
    if (results.length !== pending.length) {
      throw new Error(
        `OSV querybatch returned ${results.length} results for ${pending.length} queries`,
      );
    }

    const nextPending: typeof pending = [];
    for (const [requestIndex, item] of pending.entries()) {
      const result = results[requestIndex];
      if (!isObject(result)) throw new Error("Invalid OSV querybatch result entry");
      const bucket = collected[item.index];
      if (!bucket) throw new Error("OSV querybatch result index out of range");
      for (const ref of parseVulnRefs(result.vulns)) {
        const existing = bucket.get(ref.id);
        if (!existing) bucket.set(ref.id, ref);
        else if (ref.modified) existing.modified = ref.modified;
      }
      const token = result.next_page_token;
      if (token !== undefined && token !== null) {
        if (typeof token !== "string" || token.length === 0) {
          throw new Error("Invalid OSV querybatch next_page_token");
        }
        nextPending.push({ ...item, pageToken: token });
      }
    }
    pending = nextPending;
  }

  return queries.map((query, index) => {
    const vulns = [...(collected[index]?.values() ?? [])];
    return { query, vulns, sourceUrl, rawJson: JSON.stringify({ vulns }) };
  });
}
