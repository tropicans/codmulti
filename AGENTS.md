# AGENTS

## What This Repo Is
- `codex` is the wrapper in `scripts/codex.js`; `codex auth ...` is handled locally and all other commands are forwarded to the official `@openai/codex` CLI.
- `codex-multi-auth` is the standalone manager CLI in `scripts/codex-multi-auth.js`, which loads `dist/lib/codex-manager.js`.
- Real runtime entrypoints are root `index.ts` (plugin-host request pipeline) and `lib/codex-manager.ts` (`codex auth ...` command family).
- `dist/` is generated and should not be edited.
- If you work in `lib/` or `test/`, read the scoped instructions in `lib/AGENTS.md` or `test/AGENTS.md` first.

## Commands That Matter
- Install deps: `npm ci`
- Build required runtime files and copied assets: `npm run build`
- Full typecheck: `npm run typecheck`
- Scripts-only typecheck: `npm run typecheck:scripts`
- Lint: `npm run lint`
- Full tests: `npm test`
- Coverage gate: `npm run coverage`
- Repo hygiene gate: `npm run clean:repo:check`
- Release/package checks: `npm run pack:check` and `npm run vendor:verify`
- Local web dashboard: `codex auth web`
- Docker web dashboard: `docker compose up --build`

## CI Order
- PR CI runs: `audit:ci` -> lockfile floor test -> `clean:repo:check` -> `typecheck` -> `lint` -> `test` -> `build` -> `typecheck:scripts` -> `pack:check` -> `vendor:verify`.
- If you need one local pre-PR gate, match `docs/development/TESTING.md`: `npm run typecheck && npm run lint && npm test && npm run build`.

## Focused Verification
- Single test file: `npm test -- test/<name>.test.ts`
- Highest-value refactor guardrails from `docs/development/TESTING.md`:
- `npm test -- test/index.test.ts test/index-retry.test.ts`
- `npm test -- test/codex-manager-cli.test.ts`
- `npm test -- test/storage.test.ts test/storage-async.test.ts test/storage-recovery-paths.test.ts test/paths.test.ts`
- Codex compatibility smoke used in CI: `npm run test -- test/codex.test.ts test/host-codex-prompt.test.ts test/request-transformer.test.ts test/fetch-helpers.test.ts`

## Repo-Specific Constraints
- ESLint is strict for source: `@typescript-eslint/no-explicit-any` is an error; unused args must be prefixed with `_`.
- Tests are the only place with relaxed TS lint rules.
- This is ESM-only (`"type": "module"`) and requires Node `>=18`; CI covers Node 20 and 22.
- Build is not just `tsc`: it must also copy `lib/oauth-success.html` via `scripts/copy-oauth-success.js`.
- Auth commands need built `dist` output; the wrapper prints `Run: npm run build` if `dist/lib/codex-manager.js` is missing.
- `typecheck:scripts` only checks the allowlisted files in `tsconfig.scripts.json`, not every file under `scripts/`.
- Docker runtime is file-based; persist `CODEX_MULTI_AUTH_DIR` as a volume and publish both `1456` (web) and `1455` (OAuth callback).

## Architecture Pointers
- OAuth flow and callback server: `lib/auth/auth.ts` and `lib/auth/server.ts` (fixed callback port `1455`).
- Account rotation, health, and rate-limit behavior: `lib/accounts.ts`, `lib/request/failure-policy.ts`, `lib/request/stream-failover.ts`.
- Storage/worktree identity logic: `lib/storage.ts` and `lib/storage/paths.ts`.
- Request rewrite and Codex compatibility: `lib/request/request-transformer.ts` and `lib/request/fetch-helpers.ts`.
- Interactive settings/dashboard behavior: `lib/codex-manager.ts` and `lib/codex-manager/settings-hub.ts`.

## Easy Mistakes
- Do not edit `dist/` or rely on it in tests.
- Do not hardcode a different OAuth callback port; tests and docs assume `127.0.0.1:1455`.
- Do not use bare `fs.rm` in scripts/tests; this repo uses retry wrappers for Windows `EBUSY`/`EPERM`/`ENOTEMPTY` failures.
- Do not key project-scoped storage by worktree path; linked worktrees share identity via `resolveProjectStorageIdentityRoot`.
- Keep request invariants covered by tests: Codex routing expects `stream: true`, `store: false`, and `reasoning.encrypted_content`.
- If you change model normalization or reasoning-effort aliases, keep `scripts/codex.js` in sync with `lib/request/helpers/model-map.ts`; the wrapper runs before the TypeScript build and cannot import TS source.
