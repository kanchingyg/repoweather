# RepoWeather Master Plan

Status: accepted; MVP plus reliability release with platform-aware outdated detection, OSV vulnerability intelligence, and remediation evidence
Last updated: 2027-01-01

## 1. Purpose

RepoWeather is a local-first dependency intelligence CLI for developers and software teams,
especially teams building software with AI coding agents.

The first product answers:

- What is my software made of?
- Which direct and transitive packages do I rely on?
- Where do those packages come from?
- Which resolved versions are outdated for this host platform, and which lack useful metadata?
- Which resolved versions match OSV vulnerability advisories, with explainable match evidence?
- Which upstream projects show maintenance signals such as archival or a long gap since the last push?
- What changed since the previous scan?
- Which packages should I investigate or upgrade first?

The product starts with observable facts. It does not assign speculative risk scores and does not
make machine-learning predictions until historical data and temporal evaluation are available.

## 2. Primary object and architecture

The primary object is a scanned project, not an upstream repository.

```text
project files
  -> dependency graph
  -> package enrichment
  -> upstream repository observations
  -> analysis and reports
  -> later: temporal data and neural-network experiments
```

Scanning is local and offline. Enrichment is the only network-dependent stage. Reports read only
from SQLite.

## 3. Technology choices

- Language: TypeScript 7.0.2, native `tsc`, strict mode.
- Runtime and package manager: Bun 1.4.5.
- Storage: SQLite through `bun:sqlite`.
- HTTP: native Fetch API with an injectable fetch function for tests.
- Tests: `bun:test`.
- Build: `bun build src/cli.ts --target bun --outfile dist/cli.js`.
- Runtime dependencies: none for the MVP.
- Development verification: Flaregate pinned to a commit, plus Biome.
- No frontend.

### Why these choices

- `bun:sqlite` is synchronous and built in, which keeps the CLI small and makes transactions simple.
- Native Fetch avoids an HTTP client dependency and matches the user's stack request.
- Injecting `fetch` into the API client avoids live network calls in tests.
- `Bun.JSONC.parse` reads `bun.lock` directly. No YAML parser is needed.
- `Bun.semver.order` compares resolved versions with latest published versions. No semver package is needed.
- TypeScript 7 is used for typechecking only. Bun executes the TypeScript directly during development.
- `bun build --target bun` is required because the output uses `bun:sqlite`.

### TypeScript 7 and Bun compatibility notes

- Flaregate itself uses TypeScript 7.0.2 and Bun 1.4.5. Its `package.json` and `tsconfig.json` are
  the compatibility reference.
- `typescript@7.0.2` installs platform-specific binaries as optional dependencies. A bare global
  `tsc` may not exist; run `bun run typecheck` or `bunx tsc --noEmit`.
- Bun does not typecheck. `bun build` only transpiles. Typechecking is a separate step.
- Use `allowImportingTsExtensions` and `noEmit` because Bun resolves `.ts` imports directly while
  `tsc` only checks types.
- Use `verbatimModuleSyntax`; type-only imports must use `import type`.
- Keep modern module settings (`module: nodenext`, `moduleResolution: nodenext`), matching Flaregate.
- The CLI targets Bun, not Node. It must not be published as a Node-only binary without replacing
  `bun:sqlite` and `Bun.JSONC`.
- `Bun.semver` and `Bun.JSONC` are Bun 1.4 APIs. Document Bun >= 1.4 as the runtime requirement.

## 4. Inspected Flaregate evidence

Repository inspected: `kanchingyg/flaregate` at commit `3eb52cc71c8b0e57a554146ef294249bc9bdfbce`.

Observed layout:

```text
flaregate/
  src/
    cli.ts
    commands/
    devlog.ts
    ...
  test/
  package.json
  tsconfig.json
  biome.json
  bun.lock
```

Observed toolchain:

- `typescript`: `7.0.2`
- `@types/bun`: `latest`
- `@types/node`: `^22`
- `@biomejs/biome`: `2.6.10`
- scripts: `bun test`, `tsc --noEmit`, `bun build`
- no `packageManager` field in `package.json`

Observed `bun.lock` format:

- `lockfileVersion: 2`, `configVersion: 1`
- JSONC object with trailing commas, parseable by `Bun.JSONC.parse`.
- `workspaces`: map from workspace path to `{ name, dependencies, devDependencies }`.
  The root workspace uses the empty string as its key.
- `packages`: map from lock key to tuple:
  `[resolution, registry, metadata, integrity]`.
- Flaregate has 86 package entries.
- Direct dependencies are declared under `workspaces[""]`.
- `metadata.dependencies`, `metadata.optionalDependencies`, `metadata.peerDependencies`,
  `metadata.os`, `metadata.cpu`, and `metadata.libc` are present in the format.
- Nested keys represent packages resolved below another package:
  `bun-types/@types/node` and `bun-types/@types/node/undici-types`.
  Flaregate contains both top-level and nested versions of `@types/node` and `undici-types`.
  The parser must therefore resolve from the nearest ancestor key before falling back toward root.

## 5. Module boundaries

```text
src/
  cli.ts                 argument parsing and command dispatch
  commands/
    scan.ts              local scan orchestration
    enrich.ts            package, repository, and OSV enrichment orchestration
    report.ts            report data assembly and output
  lockfiles/
    types.ts             ecosystem-neutral graph types and parser contract
    bun.ts               Bun lockfile adapter
    index.ts             lockfile registry and detection
  db/
    schema.ts            SQL schema and migration entry point
    store.ts             typed SQLite persistence and queries
  enrich/
    client.ts            Fetch client, User-Agent, retries, error types
    packages.ts          packages.ecosyste.ms adapter
    repos.ts             repos.ecosyste.ms adapter
  osv/
    query.ts             querybatch requests and pagination
    records.ts           vulnerability record fetch and normalization
    match.ts             local SEMVER/npm ECOSYSTEM range matcher
  report/
    platform.ts          host platform detection and os/cpu/libc assessment
    remediation.ts       dependency path tracing and upgrade implications
    build.ts             report model from stored snapshots
    render.ts            human-readable rendering
  util/
    paths.ts             project and database path resolution
    hash.ts              SHA-256 helpers
    time.ts              ISO timestamps
```

This is intentionally small. No dependency-injection framework, ORM, plugin loader, or web server.

### Lockfile parser contract

Each lockfile adapter returns the same normalized graph:

- lockfile path and format version
- workspaces: path, name, declared dependency edges
- package nodes: lock key, ecosystem, name, resolved version, resolution, registry, integrity,
  OS restrictions, CPU restrictions, libc restrictions
- dependency edges:
  - source workspace path or package lock key
  - target package lock key or workspace path when resolved
  - dependency name and declared range
  - type: production, development, optional, or peer
  - optional flag
  - direct flag
- unresolved edges, preserved rather than dropped

The generic application and report never import Bun-specific parsing details. Adding npm or pnpm
later means adding another adapter behind the same contract.

## 6. Lockfile adapters

Adapters live behind the same `LockfileAdapter` contract in `src/lockfiles/`:

- `bun.lock` via `src/lockfiles/bun.ts` (lockfileVersion 1-3).
- `package-lock.json` via `src/lockfiles/npm.ts` (lockfileVersion 2-3). It reads the
  `packages` map, treats the `""` root entry as the root workspace, resolves dependency
  names to package nodes, and skips `link: true` entries with a warning.

`pnpm-lock.yaml`, `yarn.lock`, and `npm-shrinkwrap.json` are still unsupported and are
rejected with a clear error.

## 6. Bun lockfile parsing model

The Bun adapter:

1. Reads `bun.lock` with `Bun.JSONC.parse`.
2. Validates the top-level object, `workspaces`, and `packages`.
3. Builds package nodes from `packages` tuples.
   - Tuple parsing preserves the resolved `name@version`, registry, integrity, and metadata.
   - `metadata.dependencies` becomes production edges.
   - `metadata.optionalDependencies` becomes optional edges.
   - `metadata.peerDependencies` becomes peer edges.
   - `metadata.peerDependenciesMeta[name].optional` is preserved on peer edges.
   - `metadata.os`, `metadata.cpu`, and `metadata.libc` are normalized to string arrays.
4. Builds direct workspace edges from each workspace entry:
   - `dependencies` -> production
   - `devDependencies` -> development
   - `optionalDependencies` -> optional
   - `peerDependencies` -> peer
5. Resolves each edge target:
   - For a package dependency, try the current package key plus dependency name first.
   - Walk up ancestor package keys using package-aware key segmentation, so scoped names such as
     `@types/node` are handled as one path segment.
   - Fall back to the top-level package key.
   - For workspace dependencies, match a workspace by name before treating the dependency as external.
   - Preserve the edge with no target when the lockfile does not resolve it.
6. Marks workspace edges as direct and package edges as transitive.
7. Preserves duplicate package versions as separate nodes.

The parser does not run `bun install` and never resolves versions from the network.

## 7. SQLite data model

SQLite file: `<project>/.repoweather/repoweather.db`.

### Project and scan snapshots

- `projects`
  - `id`, canonical `root_path` unique, `name`, `ecosystem`, `created_at`
- `scans`
  - `id`, `project_id`, `scanned_at`, lockfile path, lockfile version, lockfile hash,
    manifest hash, workspace/package/edge counts
- `workspaces`
  - `id`, `scan_id`, workspace `path`, workspace `name`

Each scan is immutable. Rescanning appends a new scan and its graph. This preserves dependency
drift and provides historical inputs for later temporal analysis.

### Dependency graph

- `packages`
  - global package identity: `id`, `ecosystem`, `name`, `version`, unique tuple
- `scan_packages`
  - snapshot membership and lock details:
    `scan_id`, `package_id`, `lock_key`, `resolution`, `registry`, `integrity`,
    `direct`, `os_json`, `cpu_json`, `libc_json`
- `edges`
  - `scan_id`, source kind/key, optional target kind/key, dependency `name`, declared `range`,
    dependency `type`, `optional`, `direct`
  - source and target keys reference workspace paths or package lock keys within the same scan
  - unresolved edges remain present with a null target

Platform restrictions stay on the package node because they describe where the package can run.
Dependency type, optionality, and directness stay on edges because the same package can be reached
in multiple ways.

### Enrichment observations

- `package_observations`
  - `ecosystem`, `name`, `observed_at`, `found`
  - verified API fields only: `repository_url`, `licenses`, `latest_release_version`,
    `latest_release_published_at`, `first_release_published_at`, `dependent_repos_count`,
    `dependent_packages_count`, `downloads`, `status`
  - `source_url`, `raw_json`
- `repositories`
  - `id`, `host`, `full_name`, unique pair
- `repo_observations`
  - `repository_id`, `observed_at`, `found`, archived, fork, pushed_at, stars, forks,
    open issues, subscribers, tags count, latest tag published at, language, license,
    `source_url`, `raw_json`
- `enrichment_runs`
  - run timestamp, scan id, requested/found/missing/error counts for auditability
- `vulnerability_records`
  - append-only OSV advisories: `osv_id`, `observed_at`, modified/withdrawn timestamps, summary,
    aliases JSON, published severity JSON, `source_url`, `raw_json`
- `vulnerability_queries`
  - per package-version observation: `ecosystem`, `name`, `version`, `observed_at`, status
    (`ok` or `error`), `source_url`, `response_json`, error message
- `vulnerability_matches`
  - local match evidence linking a query to a vulnerability record: `osv_id`, `observed_at`,
    `evidence_json`, `source_url`

Observations also append rather than overwrite. Re-running enrichment adds new observations.
Reports read the latest observation for each package name or repository, and the latest
vulnerability query for each ecosystem/name/version triple. Only `ok` queries with stored match
evidence produce vulnerability findings; withdrawn advisories are excluded.

No API field is inferred. Missing fields stay null. API payloads are stored raw beside normalized
columns so future parsers can reprocess them. New vulnerability tables are created with
`CREATE TABLE IF NOT EXISTS` so existing databases adopt them without altering existing columns.

## 8. Enrichment sources

### packages.ecosyste.ms

`GET /api/v1/packages/lookup?ecosystem=npm&name=<name>`

- Response is a list; choose the exact package name match.
- Store a `found = 0` observation when the API returns no match.
- Do not treat an absent package as a risk verdict; report missing metadata.

### repos.ecosyste.ms

`GET /api/v1/repositories/lookup?url=<repository_url>`

- Only call for a package that reported a repository URL.
- Parse common GitHub/GitLab-style HTTP repository URLs into host and `owner/repo`.
- Store a `found = 0` observation when the API returns 404.
- Use only documented repository fields listed above.

### OSV (`api.osv.dev`)

- `POST /v1/querybatch` in chunks of 100 package versions, using
  `{ queries: [{ package: { ecosystem, name }, version }] }`.
- Follow `next_page_token` by re-sending only the paginated queries with their `page_token`, then
  merge vulnerability references per query.
- Fetch full records with `GET /v1/vulns/{id}`; cache them within a run and store raw JSON.
- Apply a local evidence gate before storing a match:
  - skip withdrawn advisories;
  - match exact ecosystem and package name, or package wildcard `*`;
  - accept exact `affected.versions` membership;
  - evaluate `SEMVER` and npm `ECOSYSTEM` ranges with OSV's event algorithm and ordering
    (`introduced`, `last_affected`, `fixed`, `limit`), including `0` and `*` special values;
  - return a three-way verdict: `vulnerable` with evidence, `not_vulnerable`, or `indeterminate`
    when a matching package uses `GIT`, a non-npm `ECOSYSTEM` range, malformed ranges, or
    non-semver versions for range evaluation;
  - count indeterminate advisory evaluations separately; do not store them as matches.
- Batch failures mark every query in that batch as `error`; detail-fetch failures mark affected
  package queries as `error`; package and repository stages continue.
- Preserve aliases and raw severity entries without computing scores.
- Matching stays deterministic and explainable; accuracy fixtures measure vulnerable, patched,
  unaffected, withdrawn, and ambiguous cases separately.
- Base URL override: `REPOWEATHER_OSV_API_BASE` (default `https://api.osv.dev/v1`).

### Transport rules

- Send a descriptive `User-Agent`: `RepoWeather/0.1 (+https://github.com/kanchingyg/repoweather)`.
- Retry 429 and 5xx responses a small bounded number of times.
- Transient failures are reported as errors and do not become `found = 0` observations.
- Enrichment deduplicates package names, repository URLs, and package-version queries within a run.
- Data attribution: ecosyste.ms declares its API data CC-BY-SA-4.0. OSV records preserve source and
  advisory URLs. RepoWeather records source URLs and preserves raw payloads. Review attribution and
  share-alike obligations before any paid use.

## 9. MVP scope

Commands:

```text
repoweather scan [path]
repoweather enrich
repoweather report [--all] [--json]
```

### `scan .`

- Detect `bun.lock` or `package-lock.json` and `package.json`.
- Parse the lockfile locally.
- Create or reuse the project row.
- Append a new scan and graph snapshot.
- Print scan summary: project, lockfile version, package count, direct count, edge count,
  unresolved edge count.
- Exit non-zero with a clear message for missing or unsupported files.

### `enrich`

- Load the latest scan for the current project.
- Fetch package metadata for each unique package name.
- Fetch upstream repository metadata for each unique repository URL.
- Query OSV for each unique package version and fetch matched records for local evidence.
- Store timestamped observations, including vulnerability records, queries, and matches.
- Print counts: packages, repositories, and vulnerability queries/matches/indeterminate/errors.
- Exit non-zero only when transient errors occurred.

### `report`

- Load the latest scan and latest observations.
- Report the host platform used for applicability checks.
- Print inventory summary and direct dependencies.
- Classify each package with `versionStatus` (`outdated`, `current`, `ahead`, `unknown`) and
  `platformStatus` (`applicable`, `incompatible`, `unknown`) from npm `os`/`cpu`/`libc` lists.
  Only outdated packages applicable to this host appear in `findings.outdated`; the full
  inventory keeps platform status and mismatch reasons, and counts report suppressed outdated
  packages and platform-incompatible/unknown packages.
- Print findings:
  - applicable outdated resolved versions (semver comparison against latest release)
  - OSV vulnerability matches with aliases, summary, published severity, match evidence,
    vulnerable range, installed version, patched version when a `fixed` event exists, latest
    published version and whether it satisfies the fix, dependency paths from the workspace, and
    deterministic upgrade implications, plus observation time, source URL, and advisory URL
  - archived upstream repositories
  - upstream repositories with no push in 180+ days, labelled as a maintenance signal
  - missing package or repository metadata
  - unresolved dependency edges
- Compare the latest scan with the previous scan:
  - added packages
  - removed packages
  - upgraded packages
  - downgraded packages
- `--all` lists every resolved package, not only direct packages.
- `--json` emits the complete report model for scripts and tests.

### Explicitly out of scope

- GitHub Advisory Database or other vulnerability feeds beyond OSV.
- `GIT` commit-range vulnerability matching (requires repository history).
- Neural networks or probabilistic scoring for deterministic version-range matching.
- Automated dependency upgrades; RepoWeather reports paths and implications only.
- License obligations or legal scoring.
- Non-Bun ecosystems and lockfiles. Current support: `bun.lock` (lockfileVersion 1-3) and
  `package-lock.json` (lockfileVersion 2-3); `pnpm-lock.yaml`, `yarn.lock`, and
  `npm-shrinkwrap.json` are not supported yet.
- Continuous monitoring daemon or SaaS dashboard.
- Risk scores.
- Neural networks and predictions.

## 10. Flaregate as real-world integration target

Flaregate is not only a development gate. It is also a pinned real-world test project.

- Location: `vendor/flaregate`, configured as a git submodule.
- Pinned commit: `3eb52cc71c8b0e57a554146ef294249bc9bdfbce`.
- RepoWeather never edits Flaregate files.
- Integration tests read `vendor/flaregate/package.json` and `vendor/flaregate/bun.lock`
  directly. They do not use copies that can drift silently.
- The submodule pin makes expected counts and identities stable until deliberately upgraded.
- Tests run in `test/integration/flaregate.test.ts`; unit tests stay under `test/unit/` or
  `test/*.test.ts`.
- Package script `bun run test:integration` verifies the pinned checkout exists and scans it.
- Package script `bun run test` uses an explicit test path so Flaregate's own tests inside the
  submodule are never discovered or executed.

Assertions against the pinned checkout:

- Resolved package count, direct package identities, and edge counts.
- Direct production and development classification from Flaregate's workspace declarations.
- Transitive edges and resolved versions.
- Nearest-ancestor resolution using the nested `bun-types/@types/node/undici-types` chain,
  alongside the different top-level `@types/node` and `undici-types` versions.
- Optional dependency edges and OS/CPU platform restrictions.
- Peer dependency edges from `@napi-rs/wasm-runtime`.
- Every edge target points to a valid package node or workspace in the same scan.
- Scan snapshots persist and a second scan appends history without overwriting the first.

Updating Flaregate means deliberately moving the submodule commit, running the integration test,
reviewing changed expectations, and recording the change in the devlog.

## 11. Implementation sequence

1. Create plan and devlog.
2. Initialize private GitHub repository `repoweather`.
3. Add Flaregate as a pinned git submodule at `vendor/flaregate`.
4. Scaffold Bun + TypeScript 7 project, tsconfig, Biome, Flaregate dev check, scripts.
5. Define normalized lockfile graph types and Bun lockfile parser.
6. Add unit tests plus real-world Flaregate integration tests, including nested resolution and
   platform restrictions.
7. Add SQLite schema, store, and scan snapshot persistence.
8. Add `scan` command and verify a first Flaregate scan.
9. Add Fetch client and enrichment adapters with mocked-fetch tests.
10. Run enrichment against live ecosyste.ms APIs with a descriptive User-Agent.
11. Add report model, scan diff, human renderer, and JSON output.
12. Build `dist/cli.js`, run full typecheck/lint/tests/Flaregate check, and update devlog.
13. Commit and push verified work.

## 12. Learning checkpoints

- Lockfile: understand why direct declarations and resolved graph are different.
- Resolution: understand nested key lookup and why nearest ancestor wins.
- Graph: distinguish nodes (package versions) from typed edges.
- SQLite: distinguish immutable scan snapshots from mutable latest views.
- Enrichment: understand observation timestamps and missing-data semantics.
- Later ML: use repeated upstream observations and repeated project scans for temporal labels;
  never backfill historical features with present values.
