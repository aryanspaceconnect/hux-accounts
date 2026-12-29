import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const DEFAULT_SIG_ALG = 'ML-DSA-87' as const;

export interface PinnedPublicKey {
  role: 'identity';
  kid: string;
  sigAlg: typeof DEFAULT_SIG_ALG;
  publicKeyB64: string;
  fingerprint: string;
  status: 'active' | 'retiring' | 'revoked';
  pinnedAt: string;
}

export interface IdentityAssertionPayload {
  iss: string;
  aud: string;
  usr: string;
  agt: string;
  username: string;
  scope?: string[];
  iat: number;
  nbf?: number;
  exp: number;
  jti: string;
}

export function hashStringHex(input: string, alg: 'sha256' | 'sha384' = 'sha384'): string {
  return crypto.createHash(alg).update(input, 'utf8').digest('hex');
}

export function publicKeyFingerprint(publicKeyB64: string): string {
  return hashStringHex(publicKeyB64, 'sha384').slice(0, 32);
}

export function toBase64Url(data: Uint8Array | Buffer | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  return buf.toString('base64url');
}

export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        out[key] = sortValue(entry);
      }
    }
    return out;
  }
  return value;
}

export function generateMlDsa87Keypair(): {
  publicKeyB64: string;
  secretKeyB64: string;
  fingerprint: string;
} {
  const kp = ml_dsa87.keygen();
  const publicKeyB64 = Buffer.from(kp.publicKey).toString('base64');
  const secretKeyB64 = Buffer.from(kp.secretKey).toString('base64');
  return {
    publicKeyB64,
    secretKeyB64,
    fingerprint: publicKeyFingerprint(publicKeyB64),
  };
}

/**
 * Signs an identity assertion in the exact `<payloadB64Url>.<sigB64Url>` format
 * verified offline by `hux-store`'s `StoreIdentityGate`.
 */
export function signIdentityAssertion(params: {
  payload: IdentityAssertionPayload;
  secretKeyB64: string;
  kid: string;
}): { alg: typeof DEFAULT_SIG_ALG; kid: string; token: string } {
  const canonical = canonicalizeJson(params.payload);
  const msgBytes = new TextEncoder().encode(canonical);
  const secretKey = new Uint8Array(Buffer.from(params.secretKeyB64, 'base64'));
  const sigBytes = ml_dsa87.sign(msgBytes, secretKey);
  return {
    alg: DEFAULT_SIG_ALG,
    kid: params.kid,
    token: `${toBase64Url(msgBytes)}.${toBase64Url(sigBytes)}`,
  };
}

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      SCRYPT_KEYLEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
      (err, key) => (err ? reject(err) : resolve(key))
    );
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
  const salt = Buffer.from(parts[4], 'base64url');
  const expected = Buffer.from(parts[5], 'base64url');
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      expected.byteLength,
      { N: n, r, p },
      (err, key) => (err ? reject(err) : resolve(key))
    );
  });
  if (derived.byteLength !== expected.byteLength) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function generateSessionToken(): string {
  return `hxs_${crypto.randomBytes(32).toString('base64url')}`;
}

export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export function safeTokenEquals(provided: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}
