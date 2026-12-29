import crypto from 'node:crypto';

export type IdPrefix = 'usr' | 'agt' | 'ses' | 'req' | 'out';

const CROCKFORD_LOWER = '0123456789abcdefghjkmnpqrstvwxyz';

export const PUBLIC_USER_ID_REGEX = /^usr_[0-9a-hjkmnp-tv-z]{26}$/;
export const PUBLIC_AGENT_ID_REGEX = /^agt_[0-9a-hjkmnp-tv-z]{26}$/;
export const USERNAME_REGEX = /^[a-z0-9](?:[a-z0-9_]{1,22}[a-z0-9])$/;

export const ABANDONED_CREATOR_USERNAME = 'abandoned' as const;
export const RESERVED_USERNAMES: ReadonlySet<string> = new Set([
  ABANDONED_CREATOR_USERNAME,
  'admin',
  'administrator',
  'root',
  'system',
  'hux',
  'official',
  'staff',
  'guest',
  'anonymous',
  'null',
  'undefined',
]);

export function isValidUserId(id: string): boolean {
  return typeof id === 'string' && PUBLIC_USER_ID_REGEX.test(id);
}

export function isValidAgentId(id: string): boolean {
  return typeof id === 'string' && PUBLIC_AGENT_ID_REGEX.test(id);
}

export function isValidUsername(username: string): boolean {
  return (
    typeof username === 'string' &&
    USERNAME_REGEX.test(username) &&
    !RESERVED_USERNAMES.has(username)
  );
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function isValidEmail(email: string): boolean {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

/**
 * Encodes an RFC 9562 UUIDv7 timestamp+random payload into a sortable 26-char Crockford Base32 ID.
 * Matches `hux-store`'s `generatePrefixedId` bit-for-bit.
 */
export function generatePrefixedId(prefix: IdPrefix, nowMs: number = Date.now()): string {
  const bytes = crypto.randomBytes(16);
  const ts = BigInt(Math.floor(nowMs));

  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  let bits = 0;
  let bitCount = 2;
  let out = '';
  for (let i = 0; i < 16; i++) {
    bits = (bits << 8) | bytes[i];
    bitCount += 8;
    while (bitCount >= 5) {
      bitCount -= 5;
      out += CROCKFORD_LOWER[(bits >> bitCount) & 31];
      bits &= (1 << bitCount) - 1;
    }
  }
  return `${prefix}_${out}`;
}
