# RepoWeather

Local-first dependency intelligence CLI for TypeScript/Bun projects. Scans a project's
`package.json` and `bun.lock`, stores snapshots in SQLite, enriches packages and upstream
repositories from ecosyste.ms, and reports what changed between scans.

No risk scores and no ML predictions. The current MVP reports facts and signals only.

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

- `scan` is offline and reads `package.json` and `bun.lock` (lockfileVersion 1-3). It records
  resolved versions, dependency edges, direct/transitive classification, dependency types,
  optional and peer edges, and OS/CPU/libc restrictions. Every scan is appended.
- `enrich` is the only network stage. It queries ecosyste.ms with a descriptive User-Agent and
  appends package and repository observations with source URLs and raw responses. It does not
  overwrite earlier observations.
- `report` shows direct dependencies, outdated versions, upstream maintenance signals
  (archived repositories, no push in 180+ days), missing metadata, unresolved edges, and
  package changes since the previous scan.

## MVP limits

- Only Bun lockfiles (`bun.lock`) and the npm registry ecosystem are supported.
- Vulnerability matching, license policy scoring, and ML are intentionally out of scope.
- ecosyste.ms data is CC-BY-SA-4.0. Review attribution and share-alike obligations before
  commercial use.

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
