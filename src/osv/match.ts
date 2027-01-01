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

export type OsvVerdict = "vulnerable" | "not_vulnerable" | "indeterminate";

export interface OsvEvaluation {
  verdict: OsvVerdict;
  evidence: VersionMatchEvidence[];
  reason: string | null;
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

function sortEvents(parsed: ParsedEvent[]): ParsedEvent[] {
  return parsed
    .filter((event) => event.kind !== "limit")
    .sort(
      (a, b) =>
        compareBoundary(a.value, b.value) ||
        EVENT_KINDS.indexOf(a.kind) - EVENT_KINDS.indexOf(b.kind),
    );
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

  const sorted = sortEvents(parsed);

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
 * non-npm ECOSYSTEM ranges are not locally evaluated and resolve to indeterminate
 * when no other evidence matches.
 */
export function evaluateOsvVulnerability(
  ecosystem: string,
  name: string,
  version: string,
  vuln: OsvVulnerability,
): OsvEvaluation {
  const evidence: VersionMatchEvidence[] = [];
  if (typeof vuln.withdrawn === "string" && vuln.withdrawn.length > 0) {
    return { verdict: "not_vulnerable", evidence, reason: "advisory is withdrawn" };
  }
  if (!Array.isArray(vuln.affected)) {
    return { verdict: "not_vulnerable", evidence, reason: null };
  }

  let matchedPackage = false;
  let indeterminateReason: string | null = null;
  for (const affected of vuln.affected) {
    if (!isObject(affected) || !isObject(affected.package)) continue;
    const affectedPackage = affected.package;
    if (affectedPackage.ecosystem !== ecosystem) continue;
    if (affectedPackage.name !== name && affectedPackage.name !== "*") continue;
    matchedPackage = true;

    const versions = Array.isArray(affected.versions) ? affected.versions : null;
    if (versions?.includes(version)) {
      evidence.push({
        kind: "version-list",
        matchedVersion: version,
        explanation: `version ${version} is listed in affected.versions`,
      });
    }

    if (!Array.isArray(affected.ranges)) {
      if (versions === null) indeterminateReason ??= "affected entry has no usable ranges";
      continue;
    }
    for (const range of affected.ranges) {
      if (!isObject(range) || typeof range.type !== "string") {
        indeterminateReason ??= "affected range is malformed";
        continue;
      }
      const support = rangeSupport(ecosystem, range.type);
      if (!support) {
        indeterminateReason ??= `unsupported range type ${range.type}`;
        continue;
      }
      if (!Array.isArray(range.events)) {
        indeterminateReason ??= `${range.type} range has no events`;
        continue;
      }
      const matched = evaluateRange(range as unknown as OsvRange, version);
      if (matched === null) {
        indeterminateReason ??= `could not evaluate ${range.type} range for version ${version}`;
        continue;
      }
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

  if (evidence.length > 0) {
    return { verdict: "vulnerable", evidence, reason: null };
  }
  if (!matchedPackage) {
    return { verdict: "not_vulnerable", evidence, reason: null };
  }
  if (indeterminateReason !== null) {
    return { verdict: "indeterminate", evidence, reason: indeterminateReason };
  }
  return { verdict: "not_vulnerable", evidence, reason: null };
}

export function matchOsvVulnerability(
  ecosystem: string,
  name: string,
  version: string,
  vuln: OsvVulnerability,
): VersionMatchEvidence[] {
  return evaluateOsvVulnerability(ecosystem, name, version, vuln).evidence;
}

function nextFixedAfter(sorted: ParsedEvent[], version: string): string | null {
  let vulnerable = false;
  for (const event of sorted) {
    const cmp = compareBoundary(version, event.value);
    if (event.kind === "introduced" && cmp >= 0) vulnerable = true;
    else if (event.kind === "fixed" && cmp >= 0) vulnerable = false;
    else if (event.kind === "last_affected" && cmp > 0) vulnerable = false;
  }
  if (!vulnerable) return null;

  for (const event of sorted) {
    if (compareBoundary(event.value, version) <= 0) continue;
    if (event.kind === "fixed") return event.value;
    if (event.kind === "last_affected") return null;
  }
  return null;
}

/**
 * Returns the highest explicit fixed version among matched ranges. Returns null
 * when any matched range has no fixed boundary or the installed version is not
 * a semver value.
 */
export function patchedVersionFromEvidence(
  installedVersion: string,
  evidence: VersionMatchEvidence[],
): string | null {
  if (!isSemver(installedVersion)) return null;
  const rangeEvidence = evidence.filter(
    (item) => item.kind === "range" && Array.isArray(item.events),
  );
  if (rangeEvidence.length === 0) return null;

  let patched: string | null = null;
  for (const item of rangeEvidence) {
    if (!item.events) return null;
    const parsed = parseEvents(item.events);
    if (!parsed) return null;
    const fixed = nextFixedAfter(sortEvents(parsed), installedVersion);
    if (fixed === null) return null;
    if (patched === null || compareSemver(fixed, patched) > 0) patched = fixed;
  }
  return patched;
}

function rangeInterval(events: OsvRangeEvent[], version: string): string | null {
  if (!isSemver(version)) return null;
  const parsed = parseEvents(events);
  if (!parsed) return null;

  let limitBound: string | null = null;
  for (const event of parsed) {
    if (event.kind !== "limit") continue;
    if (isWildcardLimit(event.kind, event.value)) continue;
    if (compareBoundary(version, event.value) >= 0) return null;
    if (limitBound === null || compareBoundary(event.value, limitBound) < 0) {
      limitBound = event.value;
    }
  }

  const sorted = sortEvents(parsed);
  let vulnerable = false;
  let start: string | null = null;
  let endKind: "fixed" | "last_affected" | null = null;
  let endValue: string | null = null;
  for (const event of sorted) {
    const cmp = compareBoundary(version, event.value);
    if (event.kind === "introduced") {
      if (cmp >= 0) {
        if (!vulnerable) start = event.value;
        vulnerable = true;
      }
    } else if (event.kind === "fixed") {
      if (cmp >= 0) {
        vulnerable = false;
        start = null;
      } else if (vulnerable) {
        endKind = "fixed";
        endValue = event.value;
        break;
      }
    } else if (event.kind === "last_affected") {
      if (cmp > 0) {
        vulnerable = false;
        start = null;
      } else if (vulnerable) {
        endKind = "last_affected";
        endValue = event.value;
        break;
      }
    }
  }
  if (!vulnerable) return null;

  let upper: string | null = null;
  if (limitBound !== null && (endValue === null || compareBoundary(limitBound, endValue) < 0)) {
    upper = `< ${limitBound}`;
  } else if (endValue !== null && endKind === "fixed") {
    upper = `< ${endValue}`;
  } else if (endValue !== null && endKind === "last_affected") {
    upper = `<= ${endValue}`;
  } else if (limitBound !== null) {
    upper = `< ${limitBound}`;
  }

  const lower = start === null || start === "0" ? "" : `>= ${start}`;
  const parts = [lower, upper].filter((part): part is string => part !== null && part.length > 0);
  return parts.length > 0 ? parts.join(" ") : "all versions";
}

/**
 * Formats the matched range interval containing the installed version, or the
 * explicit affected-version list when no range matched.
 */
export function describeVulnerableRange(
  installedVersion: string,
  evidence: VersionMatchEvidence[],
): string | null {
  const intervals: string[] = [];
  for (const item of evidence) {
    if (item.kind !== "range" || !Array.isArray(item.events)) continue;
    const text = rangeInterval(item.events, installedVersion);
    if (text && !intervals.includes(text)) intervals.push(text);
  }
  if (intervals.length > 0) return intervals.join("; ");

  const listed: string[] = [];
  for (const item of evidence) {
    if (item.kind !== "version-list") continue;
    const text = `affected version ${item.matchedVersion ?? installedVersion}`;
    if (!listed.includes(text)) listed.push(text);
  }
  return listed.length > 0 ? listed.join("; ") : null;
}
