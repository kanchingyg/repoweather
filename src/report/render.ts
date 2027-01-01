import {
  type MissingMetadataFinding,
  type ReportModel,
  type ReportPackage,
  STALE_DAYS,
} from "./build.ts";
import type { DependencyPath } from "./remediation.ts";

export interface RenderOptions {
  all: boolean;
}

const ISSUE_LABELS: Record<MissingMetadataFinding["issue"], string> = {
  "package-not-found": "package not found in ecosyste.ms",
  "missing-license": "license missing",
  "missing-repository-url": "no upstream repository URL",
  "repository-not-enriched": "upstream repository not enriched yet",
  "repository-not-found": "upstream repository not found",
};

function formatPath(path: DependencyPath): string {
  const root = path.workspace === "" ? "." : path.workspace;
  const steps = path.steps.map((step) => {
    const label =
      step.kind === "package"
        ? `${step.name}@${step.version ?? "unknown"}`
        : `workspace(${step.name})`;
    return `${label} (${step.type} ${step.declaredRange})`;
  });
  return [root, ...steps].join(" -> ");
}

function packageLine(pkg: ReportPackage, showDirect: boolean): string {
  const parts = [`${pkg.name}@${pkg.version}`];
  if (showDirect && pkg.direct) parts.push("direct");
  if (!showDirect && !pkg.direct) parts.push("transitive");
  if (pkg.dependencyTypes.length > 0) parts.push(pkg.dependencyTypes.join("+"));
  if (pkg.platformStatus !== "applicable") {
    const reasons = pkg.platformReasons.length > 0 ? ` (${pkg.platformReasons.join("; ")})` : "";
    parts.push(`platform ${pkg.platformStatus}${reasons}`);
  }
  if (pkg.versionStatus === "outdated") {
    const suffix = pkg.platformStatus === "applicable" ? "" : " (not applicable)";
    parts.push(`outdated -> ${pkg.latestVersion}${suffix}`);
  } else if (pkg.versionStatus === "ahead") {
    parts.push(`ahead of ${pkg.latestVersion}`);
  }
  if (pkg.license) parts.push(pkg.license);
  if (pkg.upstream) {
    parts.push(`${pkg.upstream.host}/${pkg.upstream.fullName}`);
    if (pkg.upstream.archived) parts.push("archived");
    else if (pkg.upstream.daysSincePush !== null && pkg.upstream.daysSincePush >= STALE_DAYS) {
      parts.push(`last push ${pkg.upstream.daysSincePush}d ago`);
    }
  } else if (pkg.metadataStatus === "not-enriched") {
    parts.push("not enriched");
  }
  return `  ${parts.join(" · ")}`;
}

export function renderReport(report: ReportModel, options: RenderOptions = { all: false }): string {
  const { counts, findings, changes, platform } = report;
  const libc = platform.libc ? ` · libc ${platform.libc}` : "";
  const lines = [
    `RepoWeather report — ${report.project.name}`,
    `${report.project.rootPath}`,
    `Scan #${report.scan.id} · ${report.scan.scannedAt} · ${report.scan.lockfilePath} v${report.scan.lockfileVersion}`,
    `Host platform: ${platform.os}/${platform.cpu}${libc}`,
    `${counts.packages} packages (${counts.direct} direct, ${counts.transitiveOnly} transitive-only) · ${report.scan.edgeCount} edges`,
  ];

  if (counts.notEnrichedPackages === report.scan.packageCount) {
    lines.push("", "Enrichment: not run (run `repoweather enrich`).");
  } else if (counts.notEnrichedPackages > 0) {
    lines.push(
      "",
      `Enrichment: ${counts.notEnrichedPackages} package(s) in this scan have no metadata yet. Run \`repoweather enrich\`.`,
    );
  }

  lines.push("", `Direct dependencies (${counts.direct})`);
  const direct = report.packages.filter((pkg) => pkg.direct);
  if (direct.length === 0) lines.push("  none");
  for (const pkg of direct) lines.push(packageLine(pkg, true));

  if (findings.outdated.length > 0 || counts.outdatedNotApplicable > 0) {
    lines.push("", `Outdated (${findings.outdated.length})`);
    for (const item of findings.outdated) {
      lines.push(`  ${item.name}@${item.version} -> ${item.latestVersion}`);
    }
    if (counts.outdatedNotApplicable > 0) {
      lines.push(
        `  ${counts.outdatedNotApplicable} outdated package(s) not applicable to this host suppressed (see package inventory).`,
      );
    }
  }

  if (findings.vulnerabilities.length > 0) {
    lines.push("", `Vulnerabilities (${findings.vulnerabilities.length})`);
    for (const item of findings.vulnerabilities) {
      const aliases = item.aliases.length > 0 ? ` · ${item.aliases.join(", ")}` : "";
      const platformNote =
        item.platformStatus !== "applicable" ? ` · platform ${item.platformStatus}` : "";
      const summary = item.summary ? ` · ${item.summary}` : "";
      lines.push(
        `  ${item.name}@${item.version} · ${item.osvId}${aliases}${platformNote}${summary}`,
      );
      for (const evidence of item.evidence) {
        lines.push(`    match: ${evidence.explanation}`);
      }
      const remediation = [
        `range ${item.vulnerableRange ?? "unknown"}`,
        `installed ${item.version}`,
        item.patchedVersion
          ? `patched >= ${item.patchedVersion}`
          : "patched version not stated in matched range",
      ];
      if (item.latestVersion !== null) {
        const status =
          item.latestSatisfiesPatch === true
            ? " (satisfies patch)"
            : item.latestSatisfiesPatch === false
              ? " (below patch)"
              : "";
        remediation.push(`latest ${item.latestVersion}${status}`);
      }
      lines.push(`    remediation: ${remediation.join(" · ")}`);
      if (item.paths.length === 0) {
        lines.push("    path: no path from workspace to this package node");
      } else {
        for (const path of item.paths) lines.push(`    path: ${formatPath(path)}`);
      }
      lines.push(`    upgrade: ${item.upgrade}`);
      if (item.severity.length > 0) {
        const severity = item.severity.map((entry) => `${entry.type} ${entry.score}`).join("; ");
        lines.push(`    severity: ${severity}`);
      }
      lines.push(
        `    source: ${item.sourceUrl} · ${item.advisoryUrl} · observed ${item.observedAt}`,
      );
    }
  }

  if (findings.maintenance.length > 0) {
    lines.push("", `Upstream maintenance signals (${findings.maintenance.length})`);
    for (const item of findings.maintenance) {
      const signals: string[] = [];
      if (item.archived) signals.push("archived");
      if (item.stale && item.daysSincePush !== null) {
        signals.push(`no push in ${item.daysSincePush}d`);
      }
      const lastPush = item.lastPush ? ` · last push ${item.lastPush}` : "";
      lines.push(
        `  ${item.name}@${item.version} · ${item.repository} · ${signals.join(", ")}${lastPush}`,
      );
    }
  }

  if (findings.missingMetadata.length > 0) {
    lines.push("", `Missing metadata (${findings.missingMetadata.length})`);
    for (const item of findings.missingMetadata) {
      lines.push(`  ${item.name}@${item.version} · ${ISSUE_LABELS[item.issue]}`);
    }
  }

  if (findings.unresolvedEdges.length > 0) {
    lines.push("", `Unresolved edges (${findings.unresolvedEdges.length})`);
    for (const edge of findings.unresolvedEdges) {
      lines.push(`  ${edge.fromKind}:${edge.fromKey} -> ${edge.name}@${edge.range} (${edge.type})`);
    }
  }

  lines.push("", "Changes");
  if (!changes) {
    lines.push("  no previous scan");
  } else {
    lines.push(
      `  since scan #${changes.previousScanId} (${changes.previousScannedAt}): +${changes.added.length} added, -${changes.removed.length} removed, ${changes.upgraded.length} upgraded, ${changes.downgraded.length} downgraded`,
    );
    for (const item of changes.added) lines.push(`  + ${item.name}@${item.version}`);
    for (const item of changes.removed) lines.push(`  - ${item.name}@${item.version}`);
    for (const item of changes.upgraded) {
      lines.push(`  ↑ ${item.name} ${item.from} -> ${item.to}`);
    }
    for (const item of changes.downgraded) {
      lines.push(`  ↓ ${item.name} ${item.from} -> ${item.to}`);
    }
  }

  if (options.all) {
    lines.push("", `All packages (${report.packages.length})`);
    for (const pkg of report.packages) lines.push(packageLine(pkg, false));
  } else {
    lines.push("", "Use `repoweather report --all` to list transitive packages.");
  }

  return lines.join("\n");
}
