#!/usr/bin/env bun
import { readFileSync } from "node:fs";
import { formatEnrichSummary, runEnrich } from "./commands/enrich.ts";
import { runReport } from "./commands/report.ts";
import { formatScanSummary, runScan } from "./commands/scan.ts";
import { renderReport } from "./report/render.ts";

const HELP = `repoweather: local-first dependency intelligence

Usage: repoweather <command> [options]

Commands:
  scan [path]       Scan package.json and bun.lock into a local snapshot
  enrich            Fetch package, repository, and OSV vulnerability metadata
  report            Show inventory, findings, and changes since the previous scan

Options:
  --db <path>       Use a specific SQLite database (default: ./.repoweather/repoweather.db)
  --json            Machine-readable output (scan, enrich, report)
  --all             List transitive packages (report)
  -h, --help        Show help
  -V, --version     Show version
`;

interface Parsed {
  positional: string[];
  flags: Map<string, string | true>;
  error?: string;
}

const VALUE_FLAGS = new Set(["db"]);
const BOOL_FLAGS = new Set(["json", "all", "help", "version"]);

function parseArgs(argv: string[]): Parsed {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === "-h") {
      flags.set("help", true);
      continue;
    }
    if (arg === "-V") {
      flags.set("version", true);
      continue;
    }
    if (arg.startsWith("--")) {
      const [name, inline] = arg.slice(2).split(/=(.*)/s, 2) as [string, string | undefined];
      if (!VALUE_FLAGS.has(name) && !BOOL_FLAGS.has(name)) {
        return { positional, flags, error: `unknown flag --${name}` };
      }
      if (VALUE_FLAGS.has(name)) {
        const value = inline ?? argv[++i];
        if (!value || value.startsWith("--")) {
          return { positional, flags, error: `--${name} needs a value` };
        }
        flags.set(name, value);
      } else {
        if (inline !== undefined) return { positional, flags, error: `--${name} takes no value` };
        flags.set(name, true);
      }
      continue;
    }
    if (arg.startsWith("-")) {
      return { positional, flags, error: `unknown flag ${arg}` };
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function version(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      name?: string;
      version?: string;
    };
    if (pkg.name === "repoweather" && pkg.version) return pkg.version;
  } catch {
    // fall through
  }
  return "0.1.0";
}

function str(value: string | true | undefined): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function main(): Promise<number> {
  const { positional, flags, error } = parseArgs(process.argv.slice(2));
  if (error) {
    console.error(`repoweather: ${error}`);
    return 1;
  }
  if (flags.has("version")) {
    console.log(version());
    return 0;
  }
  const command = positional[0];
  if (flags.has("help") || !command || command === "help") {
    console.log(HELP.trimEnd());
    return command || flags.has("help") ? 0 : 1;
  }
  const dbPath = str(flags.get("db"));

  try {
    if (command === "scan") {
      if (positional.length > 2) {
        console.error("repoweather: scan accepts at most one path");
        return 1;
      }
      const result = await runScan(positional[1] ?? ".", { dbPath });
      console.log(flags.has("json") ? JSON.stringify(result, null, 2) : formatScanSummary(result));
      return 0;
    }

    if (command === "enrich") {
      if (positional.length > 1) {
        console.error("repoweather: enrich accepts no positional arguments");
        return 1;
      }
      const result = await runEnrich({ dbPath });
      console.log(
        flags.has("json") ? JSON.stringify(result, null, 2) : formatEnrichSummary(result),
      );
      return result.packages.errors + result.repositories.errors + result.vulnerabilities.errors > 0
        ? 1
        : 0;
    }

    if (command === "report") {
      if (positional.length > 1) {
        console.error("repoweather: report accepts no positional arguments");
        return 1;
      }
      const report = await runReport({ dbPath });
      console.log(
        flags.has("json")
          ? JSON.stringify(report, null, 2)
          : renderReport(report, { all: flags.has("all") }),
      );
      return 0;
    }

    console.error(`repoweather: unknown command "${command}"\n\n${HELP.trimEnd()}`);
    return 1;
  } catch (error) {
    console.error(`repoweather: ${errorMessage(error)}`);
    return 1;
  }
}

const code = await main();
process.exitCode = code;
