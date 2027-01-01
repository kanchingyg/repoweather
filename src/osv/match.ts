export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type: string;
  repo?: string;
  events?: OsvRangeEvent[];
}

export interface OsvAffected {
  package?: {
    ecosystem?: string;
    name?: string;
    purl?: string;
  };
  ranges?: unknown[];
  versions?: string[];
}

export interface OsvVulnerability {
  id?: string;
  withdrawn?: string | null;
  affected?: OsvAffected[];
  [key: string]: unknown;
}

export interface VersionMatchEvidence {
  kind: "version-list" | "range";
  rangeType?: string;
  events?: OsvRangeEvent[];
  matchedVersion?: string;
  explanation: string;
}

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSemver(value: string): boolean {
  return SEMVER_RE.test(value);
}

function compareSemver(a: string, b: string): number {
  return Bun.semver.order(a, b);
}

function compareBoundary(a: string, b: string): number {
  if (a === b) return 0;
  if (a === "0") return -1;
  if (b === "0") return 1;
  return compareSemver(a, b);
}

type EventKind = "introduced" | "fixed" | "last_affected" | "limit";

interface ParsedEvent {
  kind: EventKind;
  value: string;
}

const EVENT_KINDS: EventKind[] = ["introduced", "last_affected", "fixed", "limit"];

function isWildcardLimit(kind: EventKind, value: string): boolean {
  return kind === "limit" && value.includes("*");
}

function parseEvents(raw: OsvRangeEvent[]): ParsedEvent[] | null {
  const events: ParsedEvent[] = [];
  for (const event of raw) {
    if (!isObject(event)) return null;
    const present = EVENT_KINDS.filter((kind) => typeof event[kind] === "string");
    if (present.length !== 1) return null;
    const kind = present[0];
    if (!kind) return null;
    const value = event[kind] as string;
    const valid =
      (kind === "introduced" && value === "0") || isWildcardLimit(kind, value) || isSemver(value);
    if (!valid) return null;
    events.push({ kind, value });
  }
  if (events.length === 0) return null;
  return events;
}

/**
 * Implements the OSV range evaluation pseudocode with SEMVER precedence ordering.
 * Events are sorted by version, then by event kind to mirror OSV's SortEvents.
 */
function evaluateRange(range: OsvRange, version: string): boolean | null {
  if (!Array.isArray(range.events)) return null;
  if (!isSemver(version)) return null;
  const parsed = parseEvents(range.events);
  if (!parsed) return null;

  const limits = parsed.filter((event) => event.kind === "limit");
  if (limits.length > 0) {
    const beforeLimit = limits.some(
      (event) =>
        isWildcardLimit(event.kind, event.value) || compareBoundary(version, event.value) < 0,
    );
    if (!beforeLimit) return false;
  }

  const sorted = parsed
    .filter((event) => event.kind !== "limit")
    .sort(
      (a, b) =>
        compareBoundary(a.value, b.value) ||
        EVENT_KINDS.indexOf(a.kind) - EVENT_KINDS.indexOf(b.kind),
    );

  let vulnerable = false;
  for (const event of sorted) {
    if (event.kind === "introduced" && compareBoundary(version, event.value) >= 0) {
      vulnerable = true;
    } else if (event.kind === "fixed" && compareBoundary(version, event.value) >= 0) {
      vulnerable = false;
    } else if (event.kind === "last_affected" && compareBoundary(version, event.value) > 0) {
      vulnerable = false;
    }
  }
  return vulnerable;
}

function formatEvents(events: OsvRangeEvent[]): string {
  return events
    .map((event) => {
      for (const kind of EVENT_KINDS) {
        if (typeof event[kind] === "string") return `${kind} ${event[kind]}`;
      }
      return "unknown event";
    })
    .join(", ");
}

function rangeSupport(ecosystem: string, rangeType: string): "semver" | "npm-ecosystem" | null {
  if (rangeType === "SEMVER") return "semver";
  if (rangeType === "ECOSYSTEM" && ecosystem === "npm") return "npm-ecosystem";
  return null;
}

/**
 * Evaluates one package version against an OSV vulnerability's affected entries.
 * Returns evidence for every matching explicit version or range. GIT ranges and
 * non-npm ECOSYSTEM ranges are not locally evaluated.
 */
export function matchOsvVulnerability(
  ecosystem: string,
  name: string,
  version: string,
  vuln: OsvVulnerability,
): VersionMatchEvidence[] {
  const evidence: VersionMatchEvidence[] = [];
  if (typeof vuln.withdrawn === "string" && vuln.withdrawn.length > 0) return evidence;
  if (!Array.isArray(vuln.affected)) return evidence;

  for (const affected of vuln.affected) {
    if (!isObject(affected) || !isObject(affected.package)) continue;
    const affectedPackage = affected.package;
    if (affectedPackage.ecosystem !== ecosystem) continue;
    if (affectedPackage.name !== name && affectedPackage.name !== "*") continue;

    if (Array.isArray(affected.versions) && affected.versions.includes(version)) {
      evidence.push({
        kind: "version-list",
        matchedVersion: version,
        explanation: `version ${version} is listed in affected.versions`,
      });
    }

    if (!Array.isArray(affected.ranges)) continue;
    for (const range of affected.ranges) {
      if (!isObject(range) || typeof range.type !== "string") {
        continue;
      }
      const support = rangeSupport(ecosystem, range.type);
      if (!support) continue;
      if (!Array.isArray(range.events)) continue;
      const matched = evaluateRange(range as unknown as OsvRange, version);
      if (matched !== true) continue;
      const events = range.events.filter(isObject) as OsvRangeEvent[];
      const label = support === "npm-ecosystem" ? "ECOSYSTEM (npm SemVer ordering)" : range.type;
      evidence.push({
        kind: "range",
        rangeType: range.type,
        events,
        explanation: `matched ${label} range (${formatEvents(events)})`,
      });
    }
  }

  return evidence;
}
