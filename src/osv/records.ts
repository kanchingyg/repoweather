import type { VulnerabilitySeverity } from "../db/store.ts";
import type { HttpClient } from "../enrich/client.ts";
import type { OsvVulnerability } from "./match.ts";

type JsonObject = Record<string, unknown>;

export interface OsvRecordData {
  osvId: string;
  modified: string | null;
  withdrawnAt: string | null;
  summary: string | null;
  aliases: string[];
  severity: VulnerabilitySeverity[];
}

export interface OsvRecordLookup {
  record: OsvRecordData;
  raw: OsvVulnerability;
  rawJson: string;
  sourceUrl: string;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function parseAliases(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.length > 0);
}

function parseSeverity(value: unknown): VulnerabilitySeverity[] {
  if (!Array.isArray(value)) return [];
  const entries: VulnerabilitySeverity[] = [];
  for (const item of value) {
    if (!isObject(item)) continue;
    const type = nonEmptyString(item.type);
    const score = nonEmptyString(item.score);
    if (type && score) entries.push({ type, score });
  }
  return entries;
}

export function normalizeOsvRecord(
  json: unknown,
  expectedId: string,
): { record: OsvRecordData; raw: OsvVulnerability } | null {
  if (!isObject(json)) return null;
  const osvId = nonEmptyString(json.id);
  if (osvId !== expectedId) return null;
  return {
    record: {
      osvId,
      modified: nonEmptyString(json.modified),
      withdrawnAt: nonEmptyString(json.withdrawn),
      summary: nonEmptyString(json.summary),
      aliases: parseAliases(json.aliases),
      severity: parseSeverity(json.severity),
    },
    raw: json as OsvVulnerability,
  };
}

export function vulnerabilityRecordUrl(client: HttpClient, osvId: string): string {
  return `${client.osvBase}/vulns/${encodeURIComponent(osvId)}`;
}

export function osvAdvisoryUrl(osvId: string): string {
  return `https://osv.dev/vulnerability/${encodeURIComponent(osvId)}`;
}

export async function lookupOsvVulnerability(
  client: HttpClient,
  osvId: string,
): Promise<OsvRecordLookup | null> {
  const sourceUrl = vulnerabilityRecordUrl(client, osvId);
  const result = await client.getJson(sourceUrl);
  if (result.status === 404) return null;
  const normalized = normalizeOsvRecord(result.json, osvId);
  if (!normalized) {
    throw new Error(`Malformed OSV record ${osvId} from ${sourceUrl}`);
  }
  return {
    ...normalized,
    rawJson: result.body.length > 0 ? result.body : JSON.stringify(result.json),
    sourceUrl,
  };
}
