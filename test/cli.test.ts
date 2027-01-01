import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { makeProject } from "./helpers.ts";

const CLI = join(import.meta.dir, "..", "src", "cli.ts");

function runCli(args: string[]) {
  return Bun.spawnSync([process.execPath, CLI, ...args], {
    stdout: "pipe",
    stderr: "pipe",
  });
}

describe("cli", () => {
  test("scan and report work end-to-end with JSON output", () => {
    const project = makeProject();
    try {
      const scan = runCli(["scan", project.root, "--db", project.dbPath, "--json"]);
      expect(scan.exitCode).toBe(0);
      const scanJson = JSON.parse(scan.stdout.toString()) as {
        scan: { packageCount: number; edgeCount: number; projectEcosystem: string };
      };
      expect(scanJson.scan).toMatchObject({
        packageCount: 3,
        edgeCount: 3,
        projectEcosystem: "npm",
      });

      const report = runCli(["report", "--db", project.dbPath, "--json"]);
      expect(report.exitCode).toBe(0);
      const reportJson = JSON.parse(report.stdout.toString()) as {
        counts: { packages: number; direct: number; notEnrichedPackages: number };
      };
      expect(reportJson.counts).toMatchObject({
        packages: 3,
        direct: 2,
        notEnrichedPackages: 3,
      });
    } finally {
      project.cleanup();
    }
  });

  test("rejects unknown commands and flags with exit code 1", () => {
    const unknownCommand = runCli(["nope"]);
    expect(unknownCommand.exitCode).toBe(1);
    expect(unknownCommand.stderr.toString()).toContain('unknown command "nope"');

    const unknownFlag = runCli(["scan", "--wat"]);
    expect(unknownFlag.exitCode).toBe(1);
    expect(unknownFlag.stderr.toString()).toContain("unknown flag --wat");

    const help = runCli(["--help"]);
    expect(help.exitCode).toBe(0);
    expect(help.stdout.toString()).toContain("scan [path]");
  });
});
