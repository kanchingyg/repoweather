import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import {
  assessPlatform,
  detectPlatform,
  type PlatformConstraints,
  type PlatformInfo,
  type PlatformRuntime,
} from "../../src/report/platform.ts";

const darwinX64: PlatformInfo = { os: "darwin", cpu: "x64", libc: null };

function constraints(partial: Partial<PlatformConstraints> = {}): PlatformConstraints {
  return { os: [], cpu: [], libc: [], ...partial };
}

describe("assessPlatform", () => {
  test("treats empty constraints as applicable", () => {
    expect(assessPlatform(constraints(), darwinX64)).toEqual({
      status: "applicable",
      reasons: [],
    });
  });

  test("matches positive os, cpu, and libc entries", () => {
    const host: PlatformInfo = { os: "linux", cpu: "arm64", libc: "musl" };
    expect(
      assessPlatform(constraints({ os: ["linux"], cpu: ["arm64"], libc: ["musl"] }), host),
    ).toEqual({ status: "applicable", reasons: [] });
    expect(
      assessPlatform(constraints({ os: ["linux"], cpu: ["arm64"], libc: ["musl"] }), {
        os: "linux",
        cpu: "arm64",
        libc: "glibc",
      }),
    ).toEqual({
      status: "incompatible",
      reasons: ["libc: host glibc not in [musl]"],
    });
  });

  test("supports negated entries and rejects contradictory lists", () => {
    expect(assessPlatform(constraints({ os: ["!win32"], cpu: ["!arm64"] }), darwinX64)).toEqual({
      status: "applicable",
      reasons: [],
    });
    expect(assessPlatform(constraints({ os: ["!darwin"] }), darwinX64)).toEqual({
      status: "incompatible",
      reasons: ["os: host darwin excluded by !darwin"],
    });
    expect(assessPlatform(constraints({ os: ["darwin", "!darwin"] }), darwinX64).status).toBe(
      "incompatible",
    );
    expect(assessPlatform(constraints({ cpu: ["x64", "arm64"] }), darwinX64).status).toBe(
      "applicable",
    );
  });

  test("reports all mismatches for combined platform restrictions", () => {
    expect(assessPlatform(constraints({ os: ["win32"], cpu: ["arm64"] }), darwinX64)).toEqual({
      status: "incompatible",
      reasons: ["os: host darwin not in [win32]", "cpu: host x64 not in [arm64]"],
    });
  });

  test("returns unknown when libc is needed but host libc is unknown", () => {
    expect(assessPlatform(constraints({ libc: ["glibc"] }), darwinX64)).toEqual({
      status: "unknown",
      reasons: ["libc: host value unknown; package allows [glibc]"],
    });
    expect(assessPlatform(constraints({ os: ["linux"], libc: ["glibc"] }), darwinX64)).toEqual({
      status: "incompatible",
      reasons: [
        "os: host darwin not in [linux]",
        "libc: host value unknown; package allows [glibc]",
      ],
    });
  });
});

describe("cross-platform classification matrix", () => {
  const hosts: Array<{ label: string; host: PlatformInfo }> = [
    { label: "macOS x64", host: { os: "darwin", cpu: "x64", libc: null } },
    { label: "macOS arm64", host: { os: "darwin", cpu: "arm64", libc: null } },
    { label: "Windows x64", host: { os: "win32", cpu: "x64", libc: null } },
    { label: "Windows arm64", host: { os: "win32", cpu: "arm64", libc: null } },
    { label: "Linux glibc x64", host: { os: "linux", cpu: "x64", libc: "glibc" } },
    { label: "Linux glibc arm64", host: { os: "linux", cpu: "arm64", libc: "glibc" } },
    { label: "Linux musl x64", host: { os: "linux", cpu: "x64", libc: "musl" } },
    { label: "Linux musl arm64", host: { os: "linux", cpu: "arm64", libc: "musl" } },
  ];

  test("classifies every host against positive and negated constraints", () => {
    const matrix = hosts.map(({ label, host }) => ({
      host: label,
      glibcLinux: assessPlatform(
        constraints({ os: ["linux"], cpu: ["x64"], libc: ["glibc"] }),
        host,
      ).status,
      muslLinux: assessPlatform(
        constraints({ os: ["linux"], cpu: ["arm64"], libc: ["musl"] }),
        host,
      ).status,
      nonWindows: assessPlatform(constraints({ os: ["!win32"] }), host).status,
      macOrWindows: assessPlatform(constraints({ os: ["darwin", "win32"] }), host).status,
      anyLinux: assessPlatform(constraints({ os: ["linux"], libc: ["!musl"] }), host).status,
    }));

    expect(matrix).toEqual([
      {
        host: "macOS x64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "applicable",
        macOrWindows: "applicable",
        anyLinux: "incompatible",
      },
      {
        host: "macOS arm64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "applicable",
        macOrWindows: "applicable",
        anyLinux: "incompatible",
      },
      {
        host: "Windows x64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "incompatible",
        macOrWindows: "applicable",
        anyLinux: "incompatible",
      },
      {
        host: "Windows arm64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "incompatible",
        macOrWindows: "applicable",
        anyLinux: "incompatible",
      },
      {
        host: "Linux glibc x64",
        glibcLinux: "applicable",
        muslLinux: "incompatible",
        nonWindows: "applicable",
        macOrWindows: "incompatible",
        anyLinux: "applicable",
      },
      {
        host: "Linux glibc arm64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "applicable",
        macOrWindows: "incompatible",
        anyLinux: "applicable",
      },
      {
        host: "Linux musl x64",
        glibcLinux: "incompatible",
        muslLinux: "incompatible",
        nonWindows: "applicable",
        macOrWindows: "incompatible",
        anyLinux: "incompatible",
      },
      {
        host: "Linux musl arm64",
        glibcLinux: "incompatible",
        muslLinux: "applicable",
        nonWindows: "applicable",
        macOrWindows: "incompatible",
        anyLinux: "incompatible",
      },
    ]);
  });

  test("treats unknown libc as unknown only when os and cpu allow the host", () => {
    const unknownLibcHosts: PlatformInfo[] = [
      { os: "darwin", cpu: "x64", libc: null },
      { os: "win32", cpu: "arm64", libc: null },
      { os: "linux", cpu: "x64", libc: null },
    ];
    for (const host of unknownLibcHosts) {
      expect(
        assessPlatform(constraints({ os: [host.os], cpu: [host.cpu], libc: ["glibc"] }), host),
      ).toEqual({
        status: "unknown",
        reasons: ["libc: host value unknown; package allows [glibc]"],
      });
    }
    expect(
      assessPlatform(constraints({ os: ["linux"], cpu: ["x64"], libc: ["glibc"] }), {
        os: "darwin",
        cpu: "x64",
        libc: null,
      }),
    ).toEqual({
      status: "incompatible",
      reasons: [
        "os: host darwin not in [linux]",
        "libc: host value unknown; package allows [glibc]",
      ],
    });
    expect(
      assessPlatform(constraints({ os: ["linux"], cpu: ["x64"], libc: ["glibc"] }), {
        os: "linux",
        cpu: "x64",
        libc: null,
      }),
    ).toEqual({
      status: "unknown",
      reasons: ["libc: host value unknown; package allows [glibc]"],
    });
  });
});

describe("detectPlatform", () => {
  function runtime(partial: Partial<PlatformRuntime>): PlatformRuntime {
    return { platform: "linux", arch: "x64", ...partial };
  }

  test("maps runtime os, cpu, and libc variants", () => {
    expect(detectPlatform(runtime({}))).toEqual({ os: "linux", cpu: "x64", libc: null });
    expect(
      detectPlatform(
        runtime({ report: { getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }) } }),
      ),
    ).toEqual({ os: "linux", cpu: "x64", libc: "glibc" });
    expect(detectPlatform(runtime({ report: { getReport: () => ({ header: {} }) } }))).toEqual({
      os: "linux",
      cpu: "x64",
      libc: "musl",
    });
    expect(detectPlatform(runtime({ report: { getReport: () => ({}) } }))).toEqual({
      os: "linux",
      cpu: "x64",
      libc: null,
    });
    expect(
      detectPlatform(
        runtime({
          report: {
            getReport: () => {
              throw new Error("report unavailable");
            },
          },
        }),
      ),
    ).toEqual({ os: "linux", cpu: "x64", libc: null });
    expect(
      detectPlatform(
        runtime({ platform: "darwin", report: { getReport: () => ({ header: {} }) } }),
      ),
    ).toEqual({ os: "darwin", cpu: "x64", libc: null });
    expect(
      detectPlatform(
        runtime({
          platform: "win32",
          report: { getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }) },
        }),
      ),
    ).toEqual({ os: "win32", cpu: "x64", libc: null });
  });

  test("matches the actual host runtime", () => {
    const host = detectPlatform();
    expect(host.os).toBe(process.platform);
    expect(host.cpu).toBe(process.arch);
    if (process.platform !== "linux") {
      expect(host.libc).toBeNull();
    } else if (existsSync("/etc/alpine-release")) {
      expect(host.libc).toBe("musl");
    } else {
      expect(host.libc).toBe("glibc");
    }
  });
});
