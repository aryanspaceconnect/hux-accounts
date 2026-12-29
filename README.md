# hux-accounts

Standalone identity server for the Hux ecosystem (`hux-store`, `Project-Zero`, and future Hux services).

## Responsibilities
- User accounts (`usr_*` UUIDv7 Crockford Base32 IDs, unique lowercase usernames, reserved username blocklist including `abandoned`, optional email, scrypt password hashing).
- Multi-agent registry (`agt_*` per harness/device, create & revoke independently).
- Sessions (`hxs_*` opaque tokens stored solely as SHA-256 hashes).
- Short-lived post-quantum **`ML-DSA-87`** identity assertions (`POST /v1/assertions/issue`) verified **offline** by `hux-store` with zero `userDB` lookup.
- Profile preferences & avatar metadata (`GET / PATCH /v1/me`).
- Account deletion (`DELETE /v1/me`) that scrubs PII, locks the deleted username in `reserved_usernames`, revokes sessions/agents, and notifies `hux-store` (`POST /v1/internal/accounts/deleted`) via a durable `deletion_outbox` so `hux-store` flips published objects' outer `creator.username` to `"abandoned"` while keeping `ML-DSA-87` signatures valid.

## Endpoints
- `GET  /v1/health`
- `GET  /v1/keys/public`
- `POST /v1/auth/register`
- `POST /v1/auth/login`
- `POST /v1/auth/logout`
- `GET  /v1/me`
- `PATCH /v1/me`
- `DELETE /v1/me`
- `GET  /v1/agents`
- `POST /v1/agents`
- `DELETE /v1/agents/:agentId`
- `POST /v1/assertions/issue`
- `POST /v1/internal/outbox/flush` (requires `HUX_ACCOUNTS_INTERNAL_TOKEN`)

## Scripts
- `npm start` — run server (`tsx src/main.ts`)
- `npm run keygen` — generate fresh `ML-DSA-87` identity keypair + internal token into `generated-keys/`
- `npm run build:check` — typecheck + test suite
