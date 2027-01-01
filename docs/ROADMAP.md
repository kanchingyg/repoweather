# RepoWeather Roadmap

Status: working plan for audit, features, and next steps. Evidence and verification notes
live in DEVLOG.md. Current limits live in README.md.

## 1. Audit result (2027-01-01)

Findings (source: full source audit, no code changes by the audit):

- Only `bun.lock` was accepted; `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and
  `npm-shrinkwrap.json` were rejected.
- Other inspected GitHub repos use `bun.lock`, `package-lock.json` (v3), `pnpm-lock.yaml`
  (v9), and `yarn.lock` (v1).
- `scan` summary omitted the direct count required by MASTER_PLAN.
- `runScan` read the lockfile text after parsing, so the stored hash could mismatch the
  parsed graph.
- `STALE_DAYS = 180` was duplicated in `src/report/render.ts` and `src/report/build.ts`.
- `isObject`/`stringArray`/`stringRecord` were duplicated across lockfile/enrich/osv modules.

## 2. Three useful features

1. npm (package-lock.json) lockfile adapter support (built).
   Rationale: many inspected repos (mailflare, sonicjs, nodewarden, dbwatch, pgcow,
   pg-lock-xray, veriflare, flaredump, LinkFree) use `package-lock.json` v3; RepoWeather
   becomes usable on npm projects without adding a runtime dependency (file is JSON).
   Format reference: https://docs.npmjs.com/cli/configuring-npm/package-lock-json
2. pnpm (pnpm-lock.yaml) lockfile adapter support (planned).
   Rationale: sonicjs, cloudflare_temp_email, counterscale, typescript-sdk use pnpm v9.
   Blocker: pnpm lockfiles are YAML; the project forbids runtime dependencies
   (MASTER_PLAN "No runtime dependencies"). Options: minimal YAML subset parser for the
   v9 shape, or shell out to an installed `pnpm`. Format reference:
   https://github.com/pnpm/spec/blob/master/lockfile/9.0.md
3. Cross-repo integration targets plus observation audit.
   Rationale: bun.lock repos (agent-dm, wrangler-doctor, dncp-terminal, rowguard, Rin,
   sql-hotroll, repomcp, env-phantom, mcp-crush, agent-cassette) and package-lock repos
   become scannable with the new adapter; `enrichment_runs` rows exist but no read
   accessor was found; enrich/report picked the latest scan without scoping to the
   current project.

## 3. Plan

Phases:

1. Audit and repo inspection (done).
2. npm package-lock.json adapter, shared lockfile JSON helpers, scan summary direct count,
   hash-race fix, STALE_DAYS dedup (done).
3. pnpm and yarn adapters (blocked on YAML parsing).
4. Scoped latest-scan lookup by project root; `enrichment_runs` read accessor.
5. Deduplicate remaining `isObject`/`str`/`num`/`bool`/`errorMessage` helpers.

Status update (2027-01-01, second pass):
- Done: scoped latest-scan lookup (`Store.getLatestScanForRoot`,
  `getLatestScanForProject`; `runEnrich`, `runReport`/`buildReport` pass the
  cwd-resolved project root), `Store.getEnrichmentRuns()` accessor, and helper
  dedup into `src/util/json.ts`.
- Blocked: pnpm/yarn adapters (YAML without a parser; project forbids runtime
  dependencies; no pnpm/yarn binary in the target environment).

## 4. Web evidence used

- package-lock.json format: docs.npmjs.com package-lock-json page (lockfileVersion 2/3,
  `packages` map, `""` root entry, `link: true`, `dev`/`optional` flags).
- pnpm lockfile v9 format: pnpm spec lockfile/9.0.md (`importers`, `packages`, `snapshots`).
