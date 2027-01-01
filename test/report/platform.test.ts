import { describe, expect, test } from "bun:test";
import {
  assessPlatform,
  detectPlatform,
  type PlatformConstraints,
  type PlatformInfo,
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

describe("detectPlatform", () => {
  test("reports current runtime os and cpu", () => {
    const host = detectPlatform();
    expect(host.os).toBe(process.platform);
    expect(host.cpu).toBe(process.arch);
    if (process.platform !== "linux") expect(host.libc).toBeNull();
  });
});
