# RepoWeather

Local-first dependency intelligence CLI for TypeScript/Bun projects. Scans a project's
`package.json` and a supported lockfile (`bun.lock` or `package-lock.json`), stores snapshots in SQLite, enriches packages and upstream
repositories from ecosyste.ms, queries OSV for vulnerabilities, and reports what changed between
scans.

No risk scores and no ML predictions. Reports contain facts and signals only.

## Stack

- TypeScript 7.0.2, Bun 1.4.5
- `bun:sqlite`, native Fetch, `bun:test`, `bun build`
- No runtime dependencies

## Commands

```sh
bun install
bun run build

# From a project directory, or pass a path:
bun run src/cli.ts scan .
bun run src/cli.ts enrich
bun run src/cli.ts report
bun run src/cli.ts report --all
bun run src/cli.ts report --json
```

The default database is `.repoweather/repoweather.db` inside the scanned project. Use
`--db <path>` to override it.

- `scan` is offline and reads `package.json` and a supported lockfile: `bun.lock`
  (lockfileVersion 1-3) or `package-lock.json` (lockfileVersion 2-3). It records
  resolved versions, dependency edges, direct/transitive classification, dependency types,
  optional and peer edges, and OS/CPU/libc restrictions. Every scan is appended.
- `enrich` is the only network stage. It queries ecosyste.ms and OSV with a descriptive
  User-Agent and appends package, repository, and vulnerability observations with source URLs
  and raw responses. It does not overwrite earlier observations. Set
  `REPOWEATHER_PACKAGES_API_BASE`, `REPOWEATHER_REPOS_API_BASE`, or `REPOWEATHER_OSV_API_BASE`
  to override endpoints for testing or local mirrors. Advisories whose ranges cannot be
  evaluated locally are counted as indeterminate, not reported as findings.
- `report` shows direct dependencies, platform-aware outdated versions, OSV vulnerability
  matches with evidence, upstream maintenance signals (archived repositories, no push in 180+
  days), missing metadata, unresolved edges, and package changes since the previous scan.
  Outdated findings exclude packages incompatible with (or not verifiable for) the current host;
  the full inventory keeps them with platform status and reasons. Each vulnerability finding
  includes the matched range, installed version, patched version when a `fixed` event exists,
  latest published version, dependency paths from the workspace, and deterministic upgrade
  implications.

## Current limits

- Only Bun lockfiles (`bun.lock`, lockfileVersion 1-3) and npm `package-lock.json`
  (lockfileVersion 2-3) are supported. `pnpm-lock.yaml`, `yarn.lock`, and
  `npm-shrinkwrap.json` are rejected with a clear error.
- OSV matching evaluates `SEMVER` and npm `ECOSYSTEM` ranges plus explicit affected versions.
  `GIT` ranges are not evaluated locally; withdrawn advisories are excluded, and unsupported
  ranges produce an indeterminate count. Advisory severities are displayed as published by OSV,
  not converted into risk scores. Version-range matching is deterministic; no ML is used.
- Platform checks cover `os`, `cpu`, and `libc` constraints on the current host. Non-Linux hosts
  report `libc: null`, so packages requiring a specific libc can evaluate as `unknown`.
  Detection and classification are covered by injected runtime matrices for macOS, Windows,
  Linux glibc, and Linux musl; actual execution is verified on the host running the tests.
- License policy scoring and ML are intentionally out of scope.
- ecosyste.ms data is CC-BY-SA-4.0. OSV records keep their source and advisory URLs; review
  upstream database attribution before commercial use.

## Development

Flaregate is pinned as a git submodule at `vendor/flaregate` (commit
`3eb52cc71c8b0e57a554146ef294249bc9bdfbce`) as a real-world test target. RepoWeather never
modifies it. Integration tests scan its actual `package.json` and `bun.lock`.

```sh
bun test ./test
bun run test:integration
bun run typecheck
bun run lint
bun run build
```

More detail: `docs/MASTER_PLAN.md` and `DEVLOG.md`.
