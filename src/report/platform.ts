export interface PlatformInfo {
  os: string;
  cpu: string;
  libc: string | null;
}

export type PlatformStatus = "applicable" | "incompatible" | "unknown";

export interface PlatformConstraints {
  os: string[];
  cpu: string[];
  libc: string[];
}

export interface PlatformAssessment {
  status: PlatformStatus;
  reasons: string[];
}

type ListCheck = { result: "pass" | "fail" | "unknown"; reason?: string };

function checkList(field: "os" | "cpu" | "libc", value: string | null, list: string[]): ListCheck {
  if (list.length === 0) return { result: "pass" };

  const positives: string[] = [];
  const negatives: string[] = [];
  for (const entry of list) {
    if (entry.startsWith("!")) negatives.push(entry.slice(1));
    else positives.push(entry);
  }

  if (value === null) {
    return {
      result: "unknown",
      reason: `${field}: host value unknown; package allows [${list.join(", ")}]`,
    };
  }
  if (negatives.includes(value)) {
    return {
      result: "fail",
      reason: `${field}: host ${value} excluded by !${value}`,
    };
  }
  if (positives.length > 0 && !positives.includes(value)) {
    return {
      result: "fail",
      reason: `${field}: host ${value} not in [${positives.join(", ")}]`,
    };
  }
  return { result: "pass" };
}

/**
 * Mirrors npm's os/cpu/libc list semantics: positive entries allow only those values,
 * negative entries exclude values, and an empty list imposes no restriction.
 */
export function assessPlatform(
  constraints: PlatformConstraints,
  host: PlatformInfo,
): PlatformAssessment {
  const checks: Array<[field: "os" | "cpu" | "libc", value: string | null, list: string[]]> = [
    ["os", host.os, constraints.os],
    ["cpu", host.cpu, constraints.cpu],
    ["libc", host.libc, constraints.libc],
  ];

  const reasons: string[] = [];
  let failed = false;
  let unknown = false;
  for (const [field, value, list] of checks) {
    const check = checkList(field, value, list);
    if (check.result === "fail") {
      failed = true;
      reasons.push(check.reason ?? `${field} mismatch`);
    } else if (check.result === "unknown") {
      unknown = true;
      reasons.push(check.reason ?? `${field} unknown`);
    }
  }

  if (failed) return { status: "incompatible", reasons };
  if (unknown) return { status: "unknown", reasons };
  return { status: "applicable", reasons: [] };
}

export interface PlatformRuntime {
  platform: string;
  arch: string;
  report?: { getReport(): unknown };
}

export function detectPlatform(runtime: PlatformRuntime = currentRuntime()): PlatformInfo {
  return {
    os: runtime.platform,
    cpu: runtime.arch,
    libc: detectLibc(runtime),
  };
}

function currentRuntime(): PlatformRuntime {
  return {
    platform: process.platform,
    arch: process.arch,
    report: process.report,
  };
}

function detectLibc(runtime: PlatformRuntime): string | null {
  if (runtime.platform !== "linux") return null;
  try {
    const report = runtime.report?.getReport();
    if (typeof report !== "object" || report === null) return null;
    const header = (report as { header?: unknown }).header;
    if (typeof header !== "object" || header === null) return null;
    const glibc = (header as { glibcVersionRuntime?: unknown }).glibcVersionRuntime;
    if (typeof glibc === "string" && glibc.length > 0) return "glibc";
    return "musl";
  } catch {
    return null;
  }
}
