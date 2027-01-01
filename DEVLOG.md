# RepoWeather Devlog

Short engineering notes. Each entry records decisions, evidence, and verification.

## 2027-01-01 — npm package-lock.json adapter and audit fixes

- Inspected other GitHub repos: many use `bun.lock` (agent-dm, wrangler-doctor, dncp-terminal,
  rowguard, Rin, sql-hotroll, repomcp, env-phantom, mcp-crush, agent-cassette), `package-lock.json`
  v3 (mailflare, sonicjs, nodewarden, dbwatch, pgcow, pg-lock-xray, veriflare, flaredump, LinkFree),
  `pnpm-lock.yaml` v9 (sonicjs, cloudflare_temp_email, counterscale, typescript-sdk), and
  `yarn.lock` v1 (microfeed). `pnpm-lock.yaml` needs a YAML parser; deferred.
- Added `src/lockfiles/npm.ts` with `parseNpmLock` and `npmLockAdapter` for `package-lock.json`
  lockfileVersion 2-3: reads the `packages` map, treats the `""` root entry as the root
  workspace, resolves dependency names to package nodes, preserves direct/transitive
  classification, optional and peer edges, platform `os`/`cpu`/`libc` fields, registry and
  integrity, and skips `link: true` entries with a warning. Unresolved edges stay null.
- Extracted `isObject`, `stringArray`, `stringRecord` into `src/lockfiles/json.ts`; `bun.ts`
  imports them.
- Registered the npm adapter in `src/lockfiles/index.ts`; `package-lock.json` removed from the
  unsupported list; unsupported message and "No lockfile found" message updated.
- Fixed scan lockfile hash race: `runScan` reads the lockfile text once and parses from that
  text via `parseProjectLockfile(root, { lockfileText })`, so stored `lockfile_sha256` matches
  the parsed graph.
- Scan summary now prints the direct edge count (MASTER_PLAN requires it).
- `render.ts` now imports `STALE_DAYS` from `build.ts` instead of duplicating `180`.
- Workspace inserts in `src/db/store.ts` now check the insert result, matching the
  neighboring project/scan/package checks.
- Scoped latest-scan lookup: added `Store.getLatestScanForRoot` and
  `Store.getLatestScanForProject`; `runEnrich` and `buildReport` (via `runReport`)
  resolve the current project root with `resolveDirectory(cwd)` and fall back to the
  global latest scan when no project matches.
- Added `Store.getEnrichmentRuns()` read accessor for the previously write-only
  `enrichment_runs` table.
- Deduplicated `isObject`, `str`, `num`, `bool`, `nonEmptyString`, `stringArray`,
  `stringRecord`, and the `JsonObject` alias into `src/util/json.ts`; osv and
  enrich modules import from there.
- pnpm/yarn adapters remain unimplemented: lockfiles are YAML and the project
  forbids runtime dependencies; no pnpm/yarn binary is available in the target
  environment.
- Verification: `bun test ./test` 67 pass 0 fail; `bun run test:integration` 7 pass
  0 fail; `bun run typecheck`, `bun run lint`, `bun run build`, `bun run check` pass;
  npm adapter tests cover parse, detection, unsupported versions, missing packages,
  link skipping, and unresolved edges; new store tests cover `getLatestScanForRoot`
  and `getEnrichmentRuns`.
- Limits: pnpm/yarn lockfiles remain unsupported; nested npm `node_modules/x/node_modules/y`
  resolution is not implemented (top-level name match only).

Next: pnpm/yarn adapters, enrichment_runs read accessor, scoped latest-scan lookup by
project, and the audit fixes for duplicated helpers in osv/enrich modules.

## 2027-01-01 — Plan before code

- Revised primary object: scanned project first, upstream repository second.
- Chose TypeScript 7.0.2 + Bun 1.4.5 + `bun:sqlite` + native Fetch + `bun:test` + `bun build`.
- Inspected `kanchingyg/flaregate` at commit `3eb52cc71c8b0e57a554146ef294249bc9bdfbce`.
  - Its `bun.lock` uses `lockfileVersion: 2`, JSONC syntax, `workspaces`, and tuple `packages`.
  - Flaregate contains nested Bun lock keys (`bun-types/@types/node`), so ancestor-aware resolution
    is required.
  - Flaregate runs TypeScript 7.0.2 and Bun 1.4.5, matching the requested stack.
- Decided to use `Bun.JSONC.parse` and `Bun.semver.order`; no YAML or semver dependency.
- Decided to preserve every scan and every enrichment observation as append-only history.
- MVP excludes vulnerability matching and all scoring/ML. First useful output is inventory,
  provenance, outdated versions, maintenance signals, missing metadata, and scan diffs.
- Flaregate stays in the repo as a pinned git submodule at `vendor/flaregate`. Integration tests
  scan its real `package.json` and `bun.lock`; Flaregate source is never modified.

Next: initialize private repository, add the pinned Flaregate submodule, and build the parser.

## 2027-01-01 — MVP implementation and verification

- Initialized private repository `kanchingyg/repoweather` and pushed the plan.
- Added Flaregate as a git submodule pinned to `3eb52cc71c8b0e57a554146ef294249bc9bdfbce`.
  RepoWeather never edits Flaregate; the checkout stayed clean through all tests and scans.
- Built the Bun lockfile parser (`src/lockfiles/bun.ts`) with nearest-ancestor key resolution,
  preserving direct/transitive edges, dependency types, optional and peer edges, and platform
  fields. Unsupported lockfiles fail with a clear error.
- Built the SQLite store (`src/db/store.ts`) with append-only scans and observations. Package
  identities are deduplicated, but every scan snapshot and observation row is retained.
- Built enrichment (`src/enrich/`) against `packages.ecosyste.ms` and `repos.ecosyste.ms` with
  a descriptive User-Agent, bounded retries, and raw response/source URL storage.
- Built report and scan diff (`src/report/`) with explicit findings only: outdated versions,
  archived/stale upstreams, missing metadata, unresolved edges, and added/removed/up/downgraded
  packages. No scores or ML.
- Verification:
  - Flaregate parser integration: 86 packages, 91 edges, 6 direct, 0 unresolved, 0 warnings.
    Nested resolution verified for `bun-types/@types/node/undici-types`.
  - `bun test ./test`: 22 pass, 0 fail.
  - `bun run typecheck`, `bun run lint`, `bun run build`: pass.
  - Live `enrich` on Flaregate: 83 unique packages looked up (all found), 11 upstream repos
    looked up (all found), 0 errors. This was a live snapshot and will drift over time.
  - `bun run check` (Flaregate gate): pass.

Next: ecosystem adapters (npm, pnpm), vulnerability data, and eventually temporal data
collection before any ML work.

## 2027-01-01 — Platform-aware outdated detection and OSV vulnerabilities

- Added `src/report/platform.ts` with injectable host `PlatformInfo { os, cpu, libc }`. Default
  detection reads `process.platform`, `process.arch`, and on Linux the report header
  `glibcVersionRuntime` (`glibc` when present, `musl` when a report header exists without it,
  `null` when unavailable; non-Linux is `null`). Platform constraints
  follow npm list semantics: positives restrict, `!value` excludes, empty list is unrestricted.
  Any concrete mismatch makes the package `incompatible`; otherwise an unknown host value makes
  it `unknown`; otherwise `applicable`. Mismatch reasons are kept per package.
- Split report `outdated` into `versionStatus` (`outdated`, `current`, `ahead`, `unknown`) and
  `platformStatus` (`applicable`, `incompatible`, `unknown`). `findings.outdated` includes only
  outdated packages applicable to the host. Counts add `outdatedNotApplicable`,
  `platformIncompatible`, `platformUnknown`, and `vulnerabilities`; full inventory retains all
  packages with platform fields and reasons.
- Added OSV integration:
  - `POST /v1/querybatch` in batches of 100, following `next_page_token` by re-sending only the
    paginated queries with their `page_token`; `GET /v1/vulns/{id}` loads full records.
  - `HttpClient` gained JSON POST support and `osvBase` (`REPOWEATHER_OSV_API_BASE`).
  - Local matcher (`src/osv/match.ts`) implements OSV's range evaluation for `SEMVER` and npm
    `ECOSYSTEM` ranges, explicit `versions`, `limit`, and withdrawn exclusion. Event tie-break
    order matches OSV: `introduced`, `last_affected`, `fixed`, `limit`. `GIT` and non-npm
    `ECOSYSTEM` ranges are skipped. Matching filters exact ecosystem and package name (including
    the `*` wildcard package).
  - New append-only tables: `vulnerability_records` (raw/normalized advisories),
    `vulnerability_queries` (per package version observation, ok/error, source and raw query
    response refs), and `vulnerability_matches` (local evidence JSON and source URL). Existing DB
    files gain the tables via `CREATE TABLE IF NOT EXISTS`; no existing columns changed.
  - Enrichment queries unique scanned package versions, caches detail records per run, applies
    the local evidence gate, and isolates batch/detail failures to affected package queries while
    package/repo stages continue.
  - Report adds traceable vulnerability findings with aliases, summary, raw severity entries,
    match explanations, observation timestamp, OSV API source URL, and advisory URL.
- Verification:
  - `bun test ./test`: 53 pass, 0 fail (matcher boundaries/prereleases/limits/malformed records,
    platform matrix, OSV pagination, SQLite append-only storage, enrich isolation, report
    findings, platform-aware lockfile fixture).
  - `bun run test:integration`: 7 pass, 0 fail (Flaregate 86 packages; host classification checks
    for darwin/x64 including incompatible Linux and arm64-only packages).
  - `bun run typecheck`, `bun run lint`, `bun run build`: pass.
  - Live OSV smoke: lodash@4.17.20 returned 4 OSV refs, all 4 matched locally with range
    evidence; live enrich/report on a temp project matched 4 advisories with 0 errors.
  - Earlier live querybatch probe on pinned Flaregate returned 0 OSV matches.

Next: ecosystem adapters (npm, pnpm) and temporal comparison of stored observations before any
ML work.

## 2027-01-01 — Reliability: cross-platform validation, accuracy fixtures, remediation intelligence

- Made platform detection injectable (`detectPlatform(runtime)` with `platform`, `arch`, optional
  `report.getReport()`) and added runtime tests for Linux glibc, Linux musl, Linux missing report
  header, throwing report API, macOS, and Windows. Added an 8-host classification matrix covering
  macOS x64/arm64, Windows x64/arm64, and Linux glibc/musl on x64/arm64 against positive, negated,
  and combined constraints. Unknown host libc stays `unknown` when `os`/`cpu` pass, and a concrete
  mismatch still wins as `incompatible`.
- Split OSV matching into `evaluateOsvVulnerability()` returning a three-way verdict
  (`vulnerable`, `not_vulnerable`, `indeterminate`) plus reason. Added 23 categorized accuracy
  fixtures in `test/fixtures/osv-accuracy.json` (vulnerable, patched, unaffected, withdrawn,
  ambiguous) covering boundaries, prereleases, multiple ranges, explicit versions, wildcard
  packages, limits, malformed records, GIT ranges, and non-npm ECOSYSTEM ranges. Fixture results:
  17 determinate cases with 0 false positives and 0 false negatives, 6 ambiguous cases all
  classified `indeterminate`, accuracy 1.0 on determinate cases.
- Enrichment now counts indeterminate advisory evaluations separately and does not store them as
  matches. Added patched-version extraction (explicit `fixed` boundaries only) and matched-range
  interval formatting, verified against the accuracy fixtures.
- Added `src/report/remediation.ts`:
  - reverse-BFS over stored scan edges finds one shortest dependency path per direct workspace
    edge reaching the package node, preserving declared ranges/types and avoiding cycles;
  - report findings add `vulnerableRange`, `patchedVersion`, `latestVersion`,
    `latestSatisfiesPatch`, `paths`, and deterministic `upgrade` text;
  - upgrade text covers direct vs transitive paths, latest-version comparison, missing fixed
    versions, and host platform incompatibility/unknown caveats;
  - human rendering prints remediation, path, and upgrade lines per finding.
- Verification:
  - `bun test ./test`: 61 pass, 0 fail across 12 files.
  - `bun run test:integration`: 7 pass, 0 fail.
  - `bun run typecheck`, `bun run lint`, `bun run build`, `bun run check`: pass.
  - Live lodash@4.17.20 smoke: 4 OSV matches, each with range, patched version (4.17.21/4.18.0/
    4.17.23), direct path, and latest 4.18.1 satisfies the fix.
- Limit: actual cross-platform execution was verified on macOS x64 only in this environment.
  Linux glibc/musl and Windows coverage uses injected runtime detection and classification
  matrices; no Docker or alternate OS runner was available.

Next: run the suite on real Linux glibc/musl and Windows hosts, then ecosystem adapters and
temporal comparison before any ML work.
