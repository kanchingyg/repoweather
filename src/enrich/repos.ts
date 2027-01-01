import type { RepoObservationInput } from "../db/store.ts";
import type { HttpClient } from "./client.ts";

type JsonObject = Record<string, unknown>;

export interface RepositoryRef {
  host: string;
  fullName: string;
}

export interface RepoLookup {
  ref: RepositoryRef;
  found: boolean;
  observation: Omit<RepoObservationInput, "host" | "fullName" | "observedAt">;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function str(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function bool(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export function parseRepositoryUrl(value: string): RepositoryRef | null {
  let candidate = value.trim();
  if (candidate.startsWith("git+")) candidate = candidate.slice(4);
  if (candidate.startsWith("git@")) {
    const match = /^git@([^:]+):(.+?)(?:\.git)?$/.exec(candidate);
    if (!match) return null;
    candidate = `https://${match[1]}/${match[2]}`;
  }
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  const path = url.pathname.replace(/^\/+|\/+$/g, "").replace(/\.git$/, "");
  const parts = path.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  return { host: url.hostname.toLowerCase(), fullName: parts.join("/") };
}

export function repoLookupUrl(client: HttpClient, repositoryUrl: string): string {
  const params = new URLSearchParams({ url: repositoryUrl });
  return `${client.reposBase}/repositories/lookup?${params.toString()}`;
}

export function normalizeRepoLookup(
  json: unknown,
  ref: RepositoryRef,
  sourceUrl: string,
  rawBody: string,
  status: number,
): RepoLookup {
  const match = status === 200 && isObject(json) ? json : null;
  if (!match) {
    return {
      ref,
      found: false,
      observation: {
        found: false,
        archived: null,
        fork: null,
        pushedAt: null,
        stargazersCount: null,
        forksCount: null,
        openIssuesCount: null,
        subscribersCount: null,
        tagsCount: null,
        latestTagPublishedAt: null,
        language: null,
        license: null,
        sourceUrl,
        rawJson: rawBody.length > 0 ? rawBody : "null",
      },
    };
  }
  return {
    ref,
    found: true,
    observation: {
      found: true,
      archived: bool(match.archived),
      fork: bool(match.fork),
      pushedAt: str(match.pushed_at),
      stargazersCount: num(match.stargazers_count),
      forksCount: num(match.forks_count),
      openIssuesCount: num(match.open_issues_count),
      subscribersCount: num(match.subscribers_count),
      tagsCount: num(match.tags_count),
      latestTagPublishedAt: str(match.latest_tag_published_at),
      language: str(match.language),
      license: str(match.license),
      sourceUrl,
      rawJson: rawBody.length > 0 ? rawBody : JSON.stringify(json),
    },
  };
}

export async function lookupRepository(
  client: HttpClient,
  repositoryUrl: string,
  ref: RepositoryRef,
): Promise<RepoLookup> {
  const sourceUrl = repoLookupUrl(client, repositoryUrl);
  const result = await client.getJson(sourceUrl);
  return normalizeRepoLookup(result.json, ref, sourceUrl, result.body, result.status);
}
