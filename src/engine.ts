import {
  DEFAULT_SIG_ALG,
  hashPassword,
  publicKeyFingerprint,
  signIdentityAssertion,
  verifyPassword,
  type PinnedPublicKey,
} from './crypto.ts';
import {
  generatePrefixedId,
  isValidAgentId,
  isValidEmail,
  isValidUserId,
  isValidUsername,
  normalizeEmail,
} from './ids.ts';
import {
  AccountsStore,
  type AgentRecord,
  type DeletionOutboxRecord,
  type SessionRecord,
  type UserRecord,
} from './store.ts';

export interface AccountsEngineOptions {
  store?: AccountsStore;
  issuer?: string;
  assertionTtlSec?: number;
  sessionTtlMs?: number;
  signingKey: {
    kid: string;
    secretKeyB64: string;
    publicKeyB64?: string;
  };
  /** Base URL of `hux-store` for `POST /v1/internal/accounts/deleted`. */
  huxStoreUrl?: string;
  /** Shared bearer token matching `hux-store`'s `HUX_STORE_INTERNAL_TOKEN`. */
  huxStoreInternalToken?: string;
}

export interface IssuedAssertion {
  alg: typeof DEFAULT_SIG_ALG;
  kid: string;
  token: string;
  audience: string;
  agentId: string;
  expiresAtSec: number;
  headers: {
    'X-Hux-Identity': string;
    'X-Hux-Identity-Alg': typeof DEFAULT_SIG_ALG;
    'X-Hux-Identity-Kid': string;
  };
}

export type EngineError = { ok: false; status: number; code: string; reason: string };

const MIN_PASSWORD_LEN = 8;
const MAX_PASSWORD_LEN = 256;

export class HuxAccountsEngine {
  public readonly store: AccountsStore;
  public readonly issuer: string;
  public readonly assertionTtlSec: number;
  public readonly sessionTtlMs: number;
  private readonly signingKey: { kid: string; secretKeyB64: string; publicKeyB64?: string };
  private readonly huxStoreUrl?: string;
  private readonly huxStoreInternalToken?: string;
  private readonly keyPinnedAt = new Date().toISOString();

  constructor(options: AccountsEngineOptions) {
    this.store = options.store ?? new AccountsStore(':memory:');
    this.issuer = options.issuer ?? 'hux-accounts';
    this.assertionTtlSec = Math.min(600, Math.max(30, options.assertionTtlSec ?? 120));
    this.sessionTtlMs = options.sessionTtlMs ?? 30 * 24 * 60 * 60 * 1000;
    this.signingKey = options.signingKey;
    this.huxStoreUrl = options.huxStoreUrl?.replace(/\/+$/, '');
    this.huxStoreInternalToken = options.huxStoreInternalToken;
  }

  public getPublicKeyDescriptors(): PinnedPublicKey[] {
    if (!this.signingKey.publicKeyB64) return [];
    return [
      {
        role: 'identity',
        kid: this.signingKey.kid,
        sigAlg: DEFAULT_SIG_ALG,
        publicKeyB64: this.signingKey.publicKeyB64,
        fingerprint: publicKeyFingerprint(this.signingKey.publicKeyB64),
        status: 'active',
        pinnedAt: this.keyPinnedAt,
      },
    ];
  }

  public async register(input: {
    username: string;
    password: string;
    email?: string;
    displayName?: string;
    agentLabel?: string;
    deviceLabel?: string;
  }): Promise<
    | { ok: true; user: UserRecord; agent: AgentRecord; session: SessionRecord; sessionToken: string }
    | EngineError
  > {
    const username = typeof input.username === 'string' ? input.username.trim().toLowerCase() : '';
    if (!isValidUsername(username)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_USERNAME',
        reason: 'Username must be 3-24 lowercase letters, numbers, or underscores (no leading/trailing underscore) and not reserved.',
      };
    }

    if (typeof input.password !== 'string' || input.password.length < MIN_PASSWORD_LEN || input.password.length > MAX_PASSWORD_LEN) {
      return {
        ok: false,
        status: 400,
        code: 'WEAK_PASSWORD',
        reason: `Password must be between ${MIN_PASSWORD_LEN} and ${MAX_PASSWORD_LEN} characters.`,
      };
    }

    let email: string | null = null;
    if (input.email !== undefined && input.email !== null && String(input.email).trim() !== '') {
      const candidate = normalizeEmail(String(input.email));
      if (!isValidEmail(candidate)) {
        return { ok: false, status: 400, code: 'INVALID_EMAIL', reason: 'Email address format is invalid.' };
      }
      if (this.store.isEmailTaken(candidate)) {
        return { ok: false, status: 409, code: 'EMAIL_TAKEN', reason: 'An account with this email already exists.' };
      }
      email = candidate;
    }

    if (this.store.isUsernameTaken(username)) {
      return { ok: false, status: 409, code: 'USERNAME_TAKEN', reason: 'This username is already taken or reserved.' };
    }

    const displayName = (input.displayName?.trim() || username).slice(0, 64);
    const agentLabel = (input.agentLabel?.trim() || 'Primary Harness').slice(0, 64);
    const deviceLabel = (input.deviceLabel?.trim() || 'Default Device').slice(0, 64);
    const passwordHash = await hashPassword(input.password);

    const created = this.store.createUserWithDefaultAgentAndSession({
      username,
      email,
      displayName,
      passwordHash,
      agentLabel,
      deviceLabel,
      sessionTtlMs: this.sessionTtlMs,
    });

    return {
      ok: true,
      user: created.user,
      agent: created.agent,
      session: created.session,
      sessionToken: created.rawSessionToken,
    };
  }

  public async login(input: {
    identifier: string;
    password: string;
    deviceLabel?: string;
  }): Promise<
    | { ok: true; user: UserRecord; agent: AgentRecord; session: SessionRecord; sessionToken: string }
    | EngineError
  > {
    if (typeof input.identifier !== 'string' || !input.identifier.trim() || typeof input.password !== 'string') {
      return { ok: false, status: 400, code: 'INVALID_CREDENTIALS', reason: 'Username/email and password are required.' };
    }
    const creds = this.store.getUserCredentialsByIdentifier(input.identifier);
    if (!creds) {
      return { ok: false, status: 401, code: 'INVALID_CREDENTIALS', reason: 'Invalid username/email or password.' };
    }
    const valid = await verifyPassword(input.password, creds.passwordHash);
    if (!valid) {
      return { ok: false, status: 401, code: 'INVALID_CREDENTIALS', reason: 'Invalid username/email or password.' };
    }
    let agent = this.store.getFirstActiveAgentForUser(creds.user.userId);
    if (!agent) {
      agent = this.store.createAgent(creds.user.userId, 'Primary Harness');
    }
    const deviceLabel = (input.deviceLabel?.trim() || 'Default Device').slice(0, 64);
    const { session, rawSessionToken } = this.store.createSession({
      userId: creds.user.userId,
      defaultAgentId: agent.agentId,
      deviceLabel,
      sessionTtlMs: this.sessionTtlMs,
    });
    return { ok: true, user: creds.user, agent, session, sessionToken: rawSessionToken };
  }

  public issueAssertion(params: {
    user: UserRecord;
    session: SessionRecord;
    audience?: string;
    agentId?: string;
    scope?: string[];
  }): { ok: true; assertion: IssuedAssertion } | EngineError {
    if (params.user.status !== 'active') {
      return { ok: false, status: 403, code: 'ACCOUNT_DELETED', reason: 'Account is no longer active.' };
    }
    const targetAgentId = params.agentId?.trim() || params.session.defaultAgentId;
    const agent = this.store.getAgentById(targetAgentId);
    if (!agent || agent.userId !== params.user.userId) {
      return { ok: false, status: 404, code: 'AGENT_NOT_FOUND', reason: 'Agent does not exist for this account.' };
    }
    if (agent.revokedAt) {
      return { ok: false, status: 403, code: 'AGENT_REVOKED', reason: 'Agent has been revoked.' };
    }

    const audience = params.audience?.trim() || 'hux-store';
    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + this.assertionTtlSec;

    const signed = signIdentityAssertion({
      payload: {
        iss: this.issuer,
        aud: audience,
        usr: params.user.userId,
        agt: agent.agentId,
        username: params.user.username,
        scope: params.scope,
        iat: nowSec,
        exp: expSec,
        jti: generatePrefixedId('req'),
      },
      secretKeyB64: this.signingKey.secretKeyB64,
      kid: this.signingKey.kid,
    });

    return {
      ok: true,
      assertion: {
        alg: signed.alg,
        kid: signed.kid,
        token: signed.token,
        audience,
        agentId: agent.agentId,
        expiresAtSec: expSec,
        headers: {
          'X-Hux-Identity': signed.token,
          'X-Hux-Identity-Alg': signed.alg,
          'X-Hux-Identity-Kid': signed.kid,
        },
      },
    };
  }

  /**
   * Trusted server-to-server exchange used by harnesses backed by an external
   * primary login provider (e.g. Supabase Auth today, any OIDC provider later).
   * Persists the mirrored user record (including email & provider link) and mints
   * a short-lived ML-DSA-87 assertion for `hux-store` with zero double login.
   */
  public exchangeFederatedAssertion(input: {
    userId: string;
    agentId: string;
    username: string;
    email?: string | null;
    displayName?: string | null;
    authProvider?: string | null;
    authSubject?: string | null;
    agentLabel?: string | null;
    audience?: string;
    scope?: string[];
  }): { ok: true; user: UserRecord; agent: AgentRecord; assertion: IssuedAssertion } | EngineError {
    const userId = typeof input.userId === 'string' ? input.userId.trim() : '';
    const agentId = typeof input.agentId === 'string' ? input.agentId.trim() : '';
    const username = typeof input.username === 'string' ? input.username.trim().toLowerCase() : '';

    if (!isValidUserId(userId)) {
      return { ok: false, status: 400, code: 'INVALID_USER_ID', reason: 'A valid usr_-prefixed userId is required.' };
    }
    if (!isValidAgentId(agentId)) {
      return { ok: false, status: 400, code: 'INVALID_AGENT_ID', reason: 'A valid agt_-prefixed agentId is required.' };
    }
    if (!isValidUsername(username)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_USERNAME',
        reason: 'Username must be 3-24 lowercase letters, numbers, or underscores and not reserved.',
      };
    }

    let email: string | null = null;
    if (input.email !== undefined && input.email !== null && String(input.email).trim() !== '') {
      const candidate = normalizeEmail(String(input.email));
      if (!isValidEmail(candidate)) {
        return { ok: false, status: 400, code: 'INVALID_EMAIL', reason: 'Email address format is invalid.' };
      }
      email = candidate;
    }

    const synced = this.store.upsertFederatedAccountAndAgent({
      userId,
      agentId,
      username,
      email,
      displayName: input.displayName,
      authProvider: input.authProvider,
      authSubject: input.authSubject,
      agentLabel: input.agentLabel,
    });
    if (!synced.ok) return synced;

    const audience = input.audience?.trim() || 'hux-store';
    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + this.assertionTtlSec;
    const signed = signIdentityAssertion({
      payload: {
        iss: this.issuer,
        aud: audience,
        usr: synced.user.userId,
        agt: synced.agent.agentId,
        username: synced.user.username,
        scope: input.scope,
        iat: nowSec,
        exp: expSec,
        jti: generatePrefixedId('req'),
      },
      secretKeyB64: this.signingKey.secretKeyB64,
      kid: this.signingKey.kid,
    });

    return {
      ok: true,
      user: synced.user,
      agent: synced.agent,
      assertion: {
        alg: signed.alg,
        kid: signed.kid,
        token: signed.token,
        audience,
        agentId: synced.agent.agentId,
        expiresAtSec: expSec,
        headers: {
          'X-Hux-Identity': signed.token,
          'X-Hux-Identity-Alg': signed.alg,
          'X-Hux-Identity-Kid': signed.kid,
        },
      },
    };
  }

  public async deleteAccountAndNotify(params: {
    userId: string;
    confirmPassword: string;
  }): Promise<{ ok: true; userId: string; storeNotified: boolean; outboxId: string } | EngineError> {
    if (typeof params.confirmPassword !== 'string' || !params.confirmPassword) {
      return { ok: false, status: 400, code: 'PASSWORD_REQUIRED', reason: 'confirmPassword is required to delete your account.' };
    }
    const passwordHash = this.store.getPasswordHashByUserId(params.userId);
    if (!passwordHash) {
      return { ok: false, status: 404, code: 'ACCOUNT_NOT_FOUND', reason: 'Active account not found.' };
    }
    const valid = await verifyPassword(params.confirmPassword, passwordHash);
    if (!valid) {
      return { ok: false, status: 403, code: 'INVALID_CREDENTIALS', reason: 'Password confirmation did not match.' };
    }

    const outbox = this.store.deleteAccountAndEnqueueOutbox(params.userId, 'hux-store');
    if (!outbox) {
      return { ok: false, status: 404, code: 'ACCOUNT_NOT_FOUND', reason: 'Active account not found.' };
    }

    const storeNotified = await this.deliverDeletionWebhook(outbox);
    return { ok: true, userId: params.userId, storeNotified, outboxId: outbox.outboxId };
  }

  public async deliverDeletionWebhook(entry: DeletionOutboxRecord): Promise<boolean> {
    if (!this.huxStoreUrl || !this.huxStoreInternalToken) {
      this.store.markOutboxAttempt(entry.outboxId, false, 'HUX_STORE_URL or HUX_STORE_INTERNAL_TOKEN not configured.');
      return false;
    }
    try {
      const res = await fetch(`${this.huxStoreUrl}/v1/internal/accounts/deleted`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.huxStoreInternalToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ ownerUserId: entry.ownerUserId }),
        signal: AbortSignal.timeout(10000),
      });
      if (res.ok) {
        this.store.markOutboxAttempt(entry.outboxId, true, null);
        return true;
      }
      const body = await res.text().catch(() => '');
      this.store.markOutboxAttempt(entry.outboxId, false, `HTTP ${res.status}: ${body.slice(0, 200)}`);
      return false;
    } catch (err) {
      this.store.markOutboxAttempt(entry.outboxId, false, err instanceof Error ? err.message : String(err));
      return false;
    }
  }

  public async flushPendingDeletions(): Promise<{ attempted: number; delivered: number; remaining: number }> {
    const pending = this.store.listPendingOutbox();
    let delivered = 0;
    for (const item of pending) {
      if (await this.deliverDeletionWebhook(item)) {
        delivered += 1;
      }
    }
    return {
      attempted: pending.length,
      delivered,
      remaining: this.store.listPendingOutbox().length,
    };
  }
}
