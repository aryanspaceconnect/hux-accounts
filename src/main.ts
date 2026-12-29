import { generateMlDsa87Keypair } from './crypto.ts';
import { HuxAccountsEngine } from './engine.ts';
import { createAccountsHttpServer } from './http-server.ts';
import { AccountsStore } from './store.ts';

function loadSigningKey(): { kid: string; secretKeyB64: string; publicKeyB64?: string } {
  const kid = process.env.HUX_IDENTITY_MLDSA87_KID?.trim();
  const secretKeyB64 = process.env.HUX_IDENTITY_MLDSA87_PRIVATE_KEY_B64?.trim();
  const publicKeyB64 = process.env.HUX_IDENTITY_MLDSA87_PUBLIC_KEY_B64?.trim() || undefined;

  if (kid && secretKeyB64) {
    return { kid, secretKeyB64, publicKeyB64 };
  }

  if (kid || secretKeyB64) {
    throw new Error(
      'Incomplete identity signing key configuration. Set both HUX_IDENTITY_MLDSA87_KID and HUX_IDENTITY_MLDSA87_PRIVATE_KEY_B64.'
    );
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'Missing ML-DSA-87 identity signing key in production. Set HUX_IDENTITY_MLDSA87_KID and HUX_IDENTITY_MLDSA87_PRIVATE_KEY_B64 (reuse hux-accounts.env from hux-store or run `npm run keygen`).'
    );
  }

  const ephemeral = generateMlDsa87Keypair();
  console.warn(
    `[hux-accounts] WARNING: using ephemeral dev ML-DSA-87 key (kid=id-dev-ephemeral, fingerprint=${ephemeral.fingerprint}).`
  );
  return {
    kid: 'id-dev-ephemeral',
    secretKeyB64: ephemeral.secretKeyB64,
    publicKeyB64: ephemeral.publicKeyB64,
  };
}

function main(): void {
  const port = Number(process.env.PORT ?? 4100);
  const host = process.env.HOST?.trim() || '0.0.0.0';
  const dbPath = process.env.HUX_ACCOUNTS_DB_PATH?.trim() || ':memory:';
  const issuer = process.env.HUX_ACCOUNTS_ISSUER?.trim() || 'hux-accounts';
  const assertionTtlSec = Number(process.env.HUX_ACCOUNTS_ASSERTION_TTL_SEC ?? 120) || 120;
  const huxStoreUrl = process.env.HUX_STORE_URL?.trim() || undefined;
  const huxStoreInternalToken = process.env.HUX_STORE_INTERNAL_TOKEN?.trim() || undefined;
  const internalToken = process.env.HUX_ACCOUNTS_INTERNAL_TOKEN?.trim() || undefined;

  const signingKey = loadSigningKey();
  const store = new AccountsStore(dbPath);

  if (dbPath === ':memory:') {
    console.warn('[hux-accounts] WARNING: running with in-memory SQLite; accounts reset on restart. Set HUX_ACCOUNTS_DB_PATH for persistence.');
  }
  if (!huxStoreUrl || !huxStoreInternalToken) {
    console.warn('[hux-accounts] WARNING: HUX_STORE_URL or HUX_STORE_INTERNAL_TOKEN unset; account deletion webhooks will queue in deletion_outbox until configured.');
  }
  if (!internalToken) {
    console.warn('[hux-accounts] WARNING: HUX_ACCOUNTS_INTERNAL_TOKEN unset; POST /v1/internal/outbox/flush fails closed with 503.');
  }

  const engine = new HuxAccountsEngine({
    store,
    issuer,
    assertionTtlSec,
    signingKey,
    huxStoreUrl,
    huxStoreInternalToken,
  });

  const server = createAccountsHttpServer(engine, { internalToken });
  server.listen(port, host, () => {
    console.log(`[hux-accounts] listening on http://${host}:${port} (issuer=${issuer}, kid=${signingKey.kid}, db=${dbPath})`);
  });

  // Periodically retry failed account-deletion notifications queued in deletion_outbox
  const outboxIntervalMs = Number(process.env.HUX_ACCOUNTS_OUTBOX_INTERVAL_MS ?? 60_000) || 60_000;
  let flushTimer: ReturnType<typeof setInterval> | null = null;
  if (huxStoreUrl && huxStoreInternalToken) {
    flushTimer = setInterval(() => {
      void engine.flushPendingDeletions().catch((err) => {
        console.warn('[hux-accounts] outbox flush error:', err instanceof Error ? err.message : String(err));
      });
    }, outboxIntervalMs);
    flushTimer.unref();
  }

  const shutdown = (signal: string) => {
    console.log(`[hux-accounts] received ${signal}, shutting down...`);
    if (flushTimer) clearInterval(flushTimer);
    server.close(() => {
      store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

main();
