import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { generateSessionToken, hashSessionToken } from './crypto.ts';
import { generatePrefixedId, normalizeEmail } from './ids.ts';

export interface UserRecord {
  userId: string;
  username: string;
  email: string | null;
  displayName: string;
  avatarUrl: string | null;
  avatarHash: string | null;
  preferences: Record<string, unknown>;
  status: 'active' | 'deleted';
  profileVersion: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface AgentRecord {
  agentId: string;
  userId: string;
  label: string;
  createdAt: string;
  revokedAt: string | null;
}

export interface SessionRecord {
  sessionId: string;
  userId: string;
  defaultAgentId: string;
  deviceLabel: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
}

export interface DeletionOutboxRecord {
  outboxId: string;
  ownerUserId: string;
  target: string;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  deliveredAt: string | null;
}

interface RawUserRow {
  user_id: string;
  username: string;
  email: string | null;
  display_name: string;
  password_hash: string | null;
  avatar_url: string | null;
  avatar_hash: string | null;
  preferences_json: string;
  status: 'active' | 'deleted';
  profile_version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface RawAgentRow {
  agent_id: string;
  user_id: string;
  label: string;
  created_at: string;
  revoked_at: string | null;
}

interface RawSessionRow {
  session_id: string;
  user_id: string;
  default_agent_id: string;
  device_label: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

interface RawOutboxRow {
  outbox_id: string;
  owner_user_id: string;
  target: string;
  attempts: number;
  last_error: string | null;
  created_at: string;
  delivered_at: string | null;
}

function toUserRecord(row: RawUserRow): UserRecord {
  let preferences: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(row.preferences_json);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      preferences = parsed as Record<string, unknown>;
    }
  } catch {
    preferences = {};
  }
  return {
    userId: row.user_id,
    username: row.username,
    email: row.email,
    displayName: row.display_name,
    avatarUrl: row.avatar_url,
    avatarHash: row.avatar_hash,
    preferences,
    status: row.status,
    profileVersion: row.profile_version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function toAgentRecord(row: RawAgentRow): AgentRecord {
  return {
    agentId: row.agent_id,
    userId: row.user_id,
    label: row.label,
    createdAt: row.created_at,
    revokedAt: row.revoked_at,
  };
}

function toSessionRecord(row: RawSessionRow): SessionRecord {
  return {
    sessionId: row.session_id,
    userId: row.user_id,
    defaultAgentId: row.default_agent_id,
    deviceLabel: row.device_label,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

function toOutboxRecord(row: RawOutboxRow): DeletionOutboxRecord {
  return {
    outboxId: row.outbox_id,
    ownerUserId: row.owner_user_id,
    target: row.target,
    attempts: row.attempts,
    lastError: row.last_error,
    createdAt: row.created_at,
    deliveredAt: row.delivered_at,
  };
}

export class AccountsStore {
  private readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(dbPath = ':memory:') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT,
        avatar_url TEXT,
        avatar_hash TEXT,
        preferences_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleted')),
        profile_version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        deleted_at TEXT
      );

      CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        label TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(user_id)
      );

      CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        user_id TEXT NOT NULL,
        default_agent_id TEXT NOT NULL,
        device_label TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(user_id),
        FOREIGN KEY (default_agent_id) REFERENCES agents(agent_id)
      );

      CREATE TABLE IF NOT EXISTS reserved_usernames (
        username TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        reserved_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS deletion_outbox (
        outbox_id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        target TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at TEXT NOT NULL,
        delivered_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_agents_user ON agents(user_id);
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_outbox_pending ON deletion_outbox(delivered_at);
    `);
  }

  public isUsernameTaken(username: string): boolean {
    const userRow = this.db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    if (userRow) return true;
    const resRow = this.db.prepare('SELECT 1 FROM reserved_usernames WHERE username = ?').get(username);
    return Boolean(resRow);
  }

  public isEmailTaken(email: string): boolean {
    const norm = normalizeEmail(email);
    const row = this.db.prepare('SELECT 1 FROM users WHERE email = ?').get(norm);
    return Boolean(row);
  }

  public createUserWithDefaultAgentAndSession(params: {
    username: string;
    email: string | null;
    displayName: string;
    passwordHash: string;
    agentLabel: string;
    deviceLabel: string;
    sessionTtlMs: number;
  }): { user: UserRecord; agent: AgentRecord; session: SessionRecord; rawSessionToken: string } {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + params.sessionTtlMs).toISOString();
    const userId = generatePrefixedId('usr', nowMs);
    const agentId = generatePrefixedId('agt', nowMs);
    const sessionId = generatePrefixedId('ses', nowMs);
    const rawSessionToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawSessionToken);
    const emailNorm = params.email ? normalizeEmail(params.email) : null;

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO users (user_id, username, email, display_name, password_hash, status, profile_version, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?)`
        )
        .run(userId, params.username, emailNorm, params.displayName, params.passwordHash, nowIso, nowIso);

      this.db
        .prepare(
          `INSERT INTO agents (agent_id, user_id, label, created_at)
           VALUES (?, ?, ?, ?)`
        )
        .run(agentId, userId, params.agentLabel, nowIso);

      this.db
        .prepare(
          `INSERT INTO sessions (session_id, token_hash, user_id, default_agent_id, device_label, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(sessionId, tokenHash, userId, agentId, params.deviceLabel, nowIso, expiresIso);

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const user = this.getUserById(userId)!;
    const agent = this.getAgentById(agentId)!;
    const session = this.getSessionById(sessionId)!;
    return { user, agent, session, rawSessionToken };
  }

  public getUserById(userId: string): UserRecord | null {
    const row = this.db.prepare('SELECT * FROM users WHERE user_id = ?').get(userId) as unknown as RawUserRow | undefined;
    return row ? toUserRecord(row) : null;
  }

  public getUserCredentialsByIdentifier(
    identifier: string
  ): { user: UserRecord; passwordHash: string } | null {
    const norm = identifier.trim().toLowerCase();
    const row = (norm.includes('@')
      ? this.db.prepare('SELECT * FROM users WHERE email = ?').get(norm)
      : this.db.prepare('SELECT * FROM users WHERE username = ?').get(norm)) as unknown as RawUserRow | undefined;
    if (!row || !row.password_hash || row.status !== 'active') return null;
    return { user: toUserRecord(row), passwordHash: row.password_hash };
  }

  public getPasswordHashByUserId(userId: string): string | null {
    const row = this.db
      .prepare('SELECT password_hash, status FROM users WHERE user_id = ?')
      .get(userId) as unknown as { password_hash: string | null; status: string } | undefined;
    if (!row || row.status !== 'active' || !row.password_hash) return null;
    return row.password_hash;
  }

  public createSession(params: {
    userId: string;
    defaultAgentId: string;
    deviceLabel: string;
    sessionTtlMs: number;
  }): { session: SessionRecord; rawSessionToken: string } {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + params.sessionTtlMs).toISOString();
    const sessionId = generatePrefixedId('ses', nowMs);
    const rawSessionToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawSessionToken);

    this.db
      .prepare(
        `INSERT INTO sessions (session_id, token_hash, user_id, default_agent_id, device_label, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(sessionId, tokenHash, params.userId, params.defaultAgentId, params.deviceLabel, nowIso, expiresIso);

    return { session: this.getSessionById(sessionId)!, rawSessionToken };
  }

  public getSessionById(sessionId: string): SessionRecord | null {
    const row = this.db
      .prepare('SELECT * FROM sessions WHERE session_id = ?')
      .get(sessionId) as unknown as RawSessionRow | undefined;
    return row ? toSessionRecord(row) : null;
  }

  public resolveActiveSession(
    rawToken: string,
    nowMs = Date.now()
  ): { session: SessionRecord; user: UserRecord } | null {
    const tokenHash = hashSessionToken(rawToken);
    const sRow = this.db
      .prepare('SELECT * FROM sessions WHERE token_hash = ?')
      .get(tokenHash) as unknown as RawSessionRow | undefined;
    if (!sRow || sRow.revoked_at) return null;
    if (Date.parse(sRow.expires_at) <= nowMs) return null;

    const uRow = this.db
      .prepare('SELECT * FROM users WHERE user_id = ?')
      .get(sRow.user_id) as unknown as RawUserRow | undefined;
    if (!uRow || uRow.status !== 'active') return null;

    return { session: toSessionRecord(sRow), user: toUserRecord(uRow) };
  }

  public revokeSession(sessionId: string): void {
    const nowIso = new Date().toISOString();
    this.db
      .prepare('UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL')
      .run(nowIso, sessionId);
  }

  public getAgentById(agentId: string): AgentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM agents WHERE agent_id = ?')
      .get(agentId) as unknown as RawAgentRow | undefined;
    return row ? toAgentRecord(row) : null;
  }

  public listAgentsForUser(userId: string): AgentRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM agents WHERE user_id = ? ORDER BY created_at ASC')
      .all(userId) as unknown as RawAgentRow[];
    return rows.map(toAgentRecord);
  }

  public getFirstActiveAgentForUser(userId: string): AgentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM agents WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at ASC LIMIT 1')
      .get(userId) as unknown as RawAgentRow | undefined;
    return row ? toAgentRecord(row) : null;
  }

  public createAgent(userId: string, label: string): AgentRecord {
    const nowIso = new Date().toISOString();
    const agentId = generatePrefixedId('agt');
    this.db
      .prepare('INSERT INTO agents (agent_id, user_id, label, created_at) VALUES (?, ?, ?, ?)')
      .run(agentId, userId, label, nowIso);
    return this.getAgentById(agentId)!;
  }

  public revokeAgent(userId: string, agentId: string): boolean {
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE agents SET revoked_at = ? WHERE agent_id = ? AND user_id = ? AND revoked_at IS NULL')
      .run(nowIso, agentId, userId);
    return Number(res.changes) > 0;
  }

  public updateProfile(params: {
    userId: string;
    displayName?: string;
    avatarUrl?: string | null;
    avatarHash?: string | null;
    preferences?: Record<string, unknown>;
  }): UserRecord | null {
    const current = this.getUserById(params.userId);
    if (!current || current.status !== 'active') return null;

    const nextDisplayName = params.displayName !== undefined ? params.displayName : current.displayName;
    const nextAvatarUrl = params.avatarUrl !== undefined ? params.avatarUrl : current.avatarUrl;
    const nextAvatarHash = params.avatarHash !== undefined ? params.avatarHash : current.avatarHash;
    const nextPrefs =
      params.preferences !== undefined
        ? { ...current.preferences, ...params.preferences }
        : current.preferences;
    const nowIso = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE users
         SET display_name = ?, avatar_url = ?, avatar_hash = ?, preferences_json = ?,
             profile_version = profile_version + 1, updated_at = ?
         WHERE user_id = ?`
      )
      .run(
        nextDisplayName,
        nextAvatarUrl,
        nextAvatarHash,
        JSON.stringify(nextPrefs),
        nowIso,
        params.userId
      );

    return this.getUserById(params.userId);
  }

  /**
   * Soft-deletes the account immediately: scrubs PII/password, reserves username
   * so nobody else can impersonate it, revokes all sessions & agents, and queues
   * a durable outbox record to notify `hux-store` (flipping creator to "abandoned").
   */
  public deleteAccountAndEnqueueOutbox(userId: string, target = 'hux-store'): DeletionOutboxRecord | null {
    const user = this.getUserById(userId);
    if (!user || user.status === 'deleted') return null;

    const nowIso = new Date().toISOString();
    const outboxId = generatePrefixedId('out');

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT OR IGNORE INTO reserved_usernames (username, reason, reserved_at)
           VALUES (?, 'deleted_account', ?)`
        )
        .run(user.username, nowIso);

      // Rename username in-row to free the unique constraint safely while keeping reserved_usernames lock
      const tombstonedName = `deleted_${userId}`;
      this.db
        .prepare(
          `UPDATE users
           SET username = ?, email = NULL, display_name = 'Deleted Account',
               password_hash = NULL, avatar_url = NULL, avatar_hash = NULL,
               preferences_json = '{}', status = 'deleted',
               profile_version = profile_version + 1, updated_at = ?, deleted_at = ?
           WHERE user_id = ?`
        )
        .run(tombstonedName, nowIso, nowIso, userId);

      this.db
        .prepare('UPDATE agents SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
        .run(nowIso, userId);

      this.db
        .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
        .run(nowIso, userId);

      this.db
        .prepare(
          `INSERT INTO deletion_outbox (outbox_id, owner_user_id, target, attempts, created_at)
           VALUES (?, ?, ?, 0, ?)`
        )
        .run(outboxId, userId, target, nowIso);

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const row = this.db
      .prepare('SELECT * FROM deletion_outbox WHERE outbox_id = ?')
      .get(outboxId) as unknown as RawOutboxRow;
    return toOutboxRecord(row);
  }

  public listPendingOutbox(): DeletionOutboxRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM deletion_outbox WHERE delivered_at IS NULL ORDER BY created_at ASC')
      .all() as unknown as RawOutboxRow[];
    return rows.map(toOutboxRecord);
  }

  public markOutboxAttempt(outboxId: string, delivered: boolean, lastError: string | null): void {
    const nowIso = new Date().toISOString();
    if (delivered) {
      this.db
        .prepare(
          'UPDATE deletion_outbox SET attempts = attempts + 1, last_error = NULL, delivered_at = ? WHERE outbox_id = ?'
        )
        .run(nowIso, outboxId);
    } else {
      this.db
        .prepare(
          'UPDATE deletion_outbox SET attempts = attempts + 1, last_error = ? WHERE outbox_id = ?'
        )
        .run(lastError, outboxId);
    }
  }

  public getStats(): {
    activeUsers: number;
    deletedUsers: number;
    activeAgents: number;
    activeSessions: number;
    pendingDeletions: number;
  } {
    const count = (sql: string): number => {
      const row = this.db.prepare(sql).get() as unknown as { c: number };
      return Number(row?.c ?? 0);
    };
    return {
      activeUsers: count(`SELECT COUNT(*) AS c FROM users WHERE status = 'active'`),
      deletedUsers: count(`SELECT COUNT(*) AS c FROM users WHERE status = 'deleted'`),
      activeAgents: count(`SELECT COUNT(*) AS c FROM agents WHERE revoked_at IS NULL`),
      activeSessions: count(`SELECT COUNT(*) AS c FROM sessions WHERE revoked_at IS NULL`),
      pendingDeletions: count(`SELECT COUNT(*) AS c FROM deletion_outbox WHERE delivered_at IS NULL`),
    };
  }

  public close(): void {
    this.db.close();
  }
}
