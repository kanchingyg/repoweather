# RepoWeather Devlog

Short engineering notes. Each entry records decisions, evidence, and verification.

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
