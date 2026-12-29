/**
 * Generates a fresh ML-DSA-87 identity signing keypair + internal bearer token
 * and writes clean `.env` files to `./generated-keys/` (gitignored).
 *
 * NOTE: If you already ran `npm run keygen` in `hux-store`, reuse those exact
 * identity key values (`hux-accounts.env`) + `HUX_STORE_INTERNAL_TOKEN` so
 * `hux-accounts` and `hux-store` already trust each other.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_SIG_ALG, generateMlDsa87Keypair, type PinnedPublicKey } from './crypto.ts';

const nowIso = new Date().toISOString();
const kid = `id-${nowIso.slice(0, 7)}`;
const kp = generateMlDsa87Keypair();
const internalToken = `acc_${crypto.randomBytes(32).toString('hex')}`;

const pinnedPublic: PinnedPublicKey = {
  role: 'identity',
  kid,
  sigAlg: DEFAULT_SIG_ALG,
  publicKeyB64: kp.publicKeyB64,
  fingerprint: kp.fingerprint,
  status: 'active',
  pinnedAt: nowIso,
};

const accountsEnv = [
  `HUX_IDENTITY_MLDSA87_KID=${kid}`,
  `HUX_IDENTITY_MLDSA87_PUBLIC_KEY_B64=${kp.publicKeyB64}`,
  `HUX_IDENTITY_MLDSA87_PRIVATE_KEY_B64=${kp.secretKeyB64}`,
  `HUX_ACCOUNTS_INTERNAL_TOKEN=${internalToken}`,
].join('\n') + '\n';

const storePinEnv = [
  `HUX_STORE_IDENTITY_KEYS_JSON=${JSON.stringify([pinnedPublic])}`,
].join('\n') + '\n';

const outDir = path.resolve(process.cwd(), 'generated-keys');
fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
fs.writeFileSync(path.join(outDir, 'hux-accounts-service.env'), accountsEnv, { mode: 0o600 });
fs.writeFileSync(path.join(outDir, 'hux-store-pin.env'), storePinEnv, { mode: 0o600 });

console.log('');
console.log('============================================================');
console.log('  HUX ACCOUNTS KEYS GENERATED & SAVED');
console.log('============================================================');
console.log(`  Folder:        ${outDir}`);
console.log(`  Identity KID:  ${kid}  (fingerprint: ${kp.fingerprint})`);
console.log('  Files:');
console.log('    1. generated-keys/hux-accounts-service.env -> Render (hux-accounts)');
console.log('    2. generated-keys/hux-store-pin.env        -> Render (hux-store)');
console.log('============================================================');
