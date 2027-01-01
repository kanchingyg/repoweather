export const USER_AGENT = "RepoWeather/0.1 (+https://github.com/kanchingyg/repoweather)";
export const DEFAULT_PACKAGES_API = "https://packages.ecosyste.ms/api/v1";
export const DEFAULT_REPOS_API = "https://repos.ecosyste.ms/api/v1";
export const DEFAULT_OSV_API = "https://api.osv.dev/v1";

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly url: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface HttpResult {
  status: number;
  body: string;
  json: unknown;
  url: string;
}

export interface HttpClientOptions {
  fetch?: FetchLike;
  packagesBase?: string;
  reposBase?: string;
  osvBase?: string;
  attempts?: number;
  retryBaseMs?: number;
  sleep?: (milliseconds: number) => Promise<void>;
  userAgent?: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class HttpClient {
  readonly fetch: FetchLike;
  readonly packagesBase: string;
  readonly reposBase: string;
  readonly osvBase: string;
  readonly attempts: number;
  readonly retryBaseMs: number;
  readonly sleep: (milliseconds: number) => Promise<void>;
  readonly userAgent: string;

  constructor(options: HttpClientOptions = {}) {
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.packagesBase = (
      options.packagesBase ??
      process.env.REPOWEATHER_PACKAGES_API_BASE ??
      DEFAULT_PACKAGES_API
    ).replace(/\/$/, "");
    this.reposBase = (
      options.reposBase ??
      process.env.REPOWEATHER_REPOS_API_BASE ??
      DEFAULT_REPOS_API
    ).replace(/\/$/, "");
    this.osvBase = (
      options.osvBase ??
      process.env.REPOWEATHER_OSV_API_BASE ??
      DEFAULT_OSV_API
    ).replace(/\/$/, "");
    this.attempts = Math.max(1, options.attempts ?? 3);
    this.retryBaseMs = options.retryBaseMs ?? 250;
    this.sleep = options.sleep ?? sleep;
    this.userAgent = options.userAgent ?? USER_AGENT;
  }

  async getJson(url: string): Promise<HttpResult> {
    return this.requestJson(url, "GET", undefined, true);
  }

  async postJson(url: string, payload: unknown): Promise<HttpResult> {
    return this.requestJson(url, "POST", JSON.stringify(payload), false);
  }

  private async requestJson(
    url: string,
    method: "GET" | "POST",
    body: string | undefined,
    allow404: boolean,
  ): Promise<HttpResult> {
    let lastError: HttpError | null = null;

    for (let attempt = 1; attempt <= this.attempts; attempt++) {
      try {
        const headers: Record<string, string> = {
          Accept: "application/json",
          "User-Agent": this.userAgent,
        };
        if (body !== undefined) headers["Content-Type"] = "application/json";
        const response = await this.fetch(url, {
          method,
          headers,
          body,
          signal: AbortSignal.timeout(20_000),
        });
        const responseBody = await response.text();
        const retryable = response.status === 429 || response.status >= 500;
        if (retryable && attempt < this.attempts) {
          lastError = new HttpError(`HTTP ${response.status} from ${url}`, response.status, url);
          const retryAfter = Number(response.headers.get("retry-after"));
          const waitMs =
            Number.isFinite(retryAfter) && retryAfter > 0
              ? Math.min(retryAfter * 1000, 10_000)
              : this.retryBaseMs * attempt;
          await this.sleep(waitMs);
          continue;
        }
        if (!response.ok && !(allow404 && response.status === 404)) {
          throw new HttpError(`HTTP ${response.status} from ${url}`, response.status, url);
        }
        let json: unknown = null;
        if (response.ok && responseBody.length > 0) {
          try {
            json = JSON.parse(responseBody);
          } catch {
            throw new HttpError(`Invalid JSON from ${url}`, response.status, url);
          }
        }
        return { status: response.status, body: responseBody, json, url };
      } catch (error) {
        if (error instanceof HttpError) {
          if (attempt < this.attempts && (error.status === null || error.status >= 500)) {
            lastError = error;
            await this.sleep(this.retryBaseMs * attempt);
            continue;
          }
          throw error;
        }
        const message = error instanceof Error ? error.message : String(error);
        lastError = new HttpError(`Request failed for ${url}: ${message}`, null, url);
        if (attempt < this.attempts) {
          await this.sleep(this.retryBaseMs * attempt);
          continue;
        }
        throw lastError;
      }
    }

    throw lastError ?? new HttpError(`Request failed for ${url}`, null, url);
  }
}
