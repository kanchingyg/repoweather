import type { PackageObservationInput } from "../db/store.ts";
import { isObject, type JsonObject, num, str } from "../util/json.ts";
import type { HttpClient } from "./client.ts";

export interface PackageLookup {
  found: boolean;
  observation: Omit<PackageObservationInput, "observedAt">;
}

export function packageLookupUrl(client: HttpClient, ecosystem: string, name: string): string {
  const params = new URLSearchParams({ ecosystem, name });
  return `${client.packagesBase}/packages/lookup?${params.toString()}`;
}

export function normalizePackageLookup(
  json: unknown,
  ecosystem: string,
  name: string,
  sourceUrl: string,
  rawBody: string,
  status: number,
): PackageLookup | null {
  if (status === 404) return null;
  const candidates = Array.isArray(json) ? json : isObject(json) ? [json] : [];
  const match = candidates.find(
    (candidate): candidate is JsonObject =>
      isObject(candidate) && candidate.name === name && candidate.ecosystem === ecosystem,
  );
  if (!match) return null;
  return {
    found: true,
    observation: {
      ecosystem,
      name,
      found: true,
      repositoryUrl: str(match.repository_url),
      licenses: str(match.licenses),
      latestReleaseVersion: str(match.latest_release_number),
      latestReleasePublishedAt: str(match.latest_release_published_at),
      firstReleasePublishedAt: str(match.first_release_published_at),
      dependentReposCount: num(match.dependent_repos_count),
      dependentPackagesCount: num(match.dependent_packages_count),
      downloads: num(match.downloads),
      status: str(match.status),
      sourceUrl,
      rawJson: rawBody.length > 0 ? rawBody : JSON.stringify(json),
    },
  };
}

export async function lookupPackage(
  client: HttpClient,
  ecosystem: string,
  name: string,
): Promise<PackageLookup> {
  const sourceUrl = packageLookupUrl(client, ecosystem, name);
  const result = await client.getJson(sourceUrl);
  const lookup = normalizePackageLookup(
    result.json,
    ecosystem,
    name,
    sourceUrl,
    result.body,
    result.status,
  );
  if (lookup) return lookup;
  return {
    found: false,
    observation: {
      ecosystem,
      name,
      found: false,
      repositoryUrl: null,
      licenses: null,
      latestReleaseVersion: null,
      latestReleasePublishedAt: null,
      firstReleasePublishedAt: null,
      dependentReposCount: null,
      dependentPackagesCount: null,
      downloads: null,
      status: null,
      sourceUrl,
      rawJson: result.body.length > 0 ? result.body : "null",
    },
  };
}
