# Contributing to Starkeep

## Setup

Follow [Requirements](README.md#requirements) and [Running the reference app locally](README.md#running-the-reference-app-locally) in the README. In short: Node 22, `npm install`, `npm run build`, and a `.env` copied from `.env.example` for the adapter you are using.

### Optional: Docker dev environment

If you already have Postgres and MongoDB locally, use them and skip Docker. Otherwise start only the database containers:

```sh
docker compose up -d postgres mongo
```

Then set `MONGODB_URL=mongodb://127.0.0.1:27017/starkeep_dev` for `ADAPTER=mongoose`, or `DATABASE_URL=postgresql://starkeep:starkeep@localhost:5432/starkeep_dev` for `ADAPTER=prisma`. The `app` service is optional.

### Running the CI checks locally

Start the database services and point the Prisma integration tests at Postgres:

```powershell
docker compose up -d postgres mongo
$env:DATABASE_URL = "postgresql://starkeep:starkeep@localhost:5432/starkeep_dev"
$env:RUN_REAL_POSTGRES_TESTS = "true"
$env:MONGODB_URL = "mongodb://127.0.0.1:27017/starkeep_dev"
npx prisma migrate deploy
npm run build
npx tsc --noEmit
npm run test:coverage -- --coverage.include='src/**/*.{ts,js}' --coverage.include='controllers/auth/*.js'
```

The Prisma tests use the local Postgres database when `RUN_REAL_POSTGRES_TESTS=true`; without it, they stay skipped and the regular in-memory test suite still runs.

## Before opening a pull request

Run both of these from the repository root:

```sh
npx tsc --noEmit
npm test
```

There is no type-check script, so call `tsc` directly. CI (`.github/workflows/test.yml`) runs `npm run build`, `npx tsc --noEmit`, and `npm test` on every push and pull request.

## Workflow

- Start every piece of work from an issue.
- Work on a branch, never directly on `main`. Use `type/short-description` branch names, such as `feat/...`, `fix/...`, `docs/...`, `chore/...`, or `test/...`.
- Open a small, focused pull request against `main` and link the issue with `Closes #N`.
- Use squash merge only.
- A pull request that changes behavior must update the docs in the same pull request.
- No direct pushes to `main`.
- If you use an AI coding agent, follow [`Agents/AGENTS.md`](Agents/AGENTS.md) and do not expand beyond the issue.

Use conventional commit messages with a short imperative subject:

```text
feat: add GitHub state cookie expiry check
fix: reject replayed refresh tokens
docs: clarify adapter setup
chore: update dev dependencies
refactor: extract OTP lockout helper
test: cover OAuth state mismatch
```

## Pull request expectations

- Keep the change small and focused on one concern.
- Describe what changed and why.
- Add or update tests when logic changes.
- Update `doc/backend.md` or `doc/starkeep-architecture.md` when behavior changes. Those documents are the project's source of truth.

## Architecture rules

- The core (`src/core/`) must never import a database driver, ORM client, or model. It talks only to the `AuthAdapter` interface.
- Database-specific code belongs in `src/adapters/` only.
- Shared security-sensitive helpers live in `src/internal/` and must not be duplicated in the app or adapters.

## Product decisions

### Locked

Decisions recorded in `doc/starkeep-architecture.md` are not changed in a pull request without opening an issue to discuss the change first.

For example, OAuth sign-in never auto-links accounts: if Google or GitHub returns an email that already exists, the request fails with `409` and the accounts are not merged (`doc/starkeep-architecture.md` section 8.2, `src/core/authService.ts`).

### Open for discussion

Strict mode is the current behavior for refresh token reuse: presenting an already-revoked refresh token returns `401` and revokes all of that user's sessions (`doc/starkeep-architecture.md` section 11). Changing it should start with an issue so the trade-offs can be discussed.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md) for how to report it privately.

## Working with coding agents

If you use a coding agent, point it at [`Agents/AGENTS.md`](Agents/AGENTS.md) before it starts work.
