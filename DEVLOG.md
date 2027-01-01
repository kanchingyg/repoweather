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
