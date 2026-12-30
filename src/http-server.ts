import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { safeTokenEquals } from './crypto.ts';
import { HuxAccountsEngine } from './engine.ts';

const MAX_JSON_BODY_BYTES = 64 * 1024;

export interface AccountsHttpServerOptions {
  /** Protects `POST /v1/internal/outbox/flush`. Defaults to `process.env.HUX_ACCOUNTS_INTERNAL_TOKEN`. */
  internalToken?: string;
  /** Optional comma-separated allowed CORS origins. */
  corsOrigins?: string[];
}

function setSecurityHeaders(
  req: IncomingMessage,
  res: ServerResponse,
  corsOrigins: string[]
): void {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('cache-control', 'no-store');
  const origin = req.headers.origin;
  if (typeof origin === 'string' && corsOrigins.length > 0) {
    if (corsOrigins.includes('*') || corsOrigins.includes(origin)) {
      res.setHeader('access-control-allow-origin', origin);
      res.setHeader('access-control-allow-headers', 'authorization, content-type');
      res.setHeader('access-control-allow-methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('vary', 'Origin');
    }
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendError(res: ServerResponse, status: number, code: string, reason: string): void {
  sendJson(res, status, { ok: false, errorCode: code, reason });
}

async function readJsonBody<T>(req: IncomingMessage): Promise<T> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_JSON_BODY_BYTES) {
      throw new Error('Request body too large.');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return (text ? JSON.parse(text) : {}) as T;
}

function extractBearer(req: IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length).trim();
  return token || null;
}

export function createAccountsHttpServer(
  engine: HuxAccountsEngine,
  options?: AccountsHttpServerOptions
): http.Server {
  const internalToken = options?.internalToken ?? process.env.HUX_ACCOUNTS_INTERNAL_TOKEN;
  const corsOrigins =
    options?.corsOrigins ??
    (process.env.HUX_ACCOUNTS_CORS_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  return http.createServer(async (req, res) => {
    setSecurityHeaders(req, res, corsOrigins);
    const method = (req.method ?? 'GET').toUpperCase();
    const url = new URL(req.url ?? '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = url.pathname;

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // Public health & telemetry
      if (method === 'GET' && pathname === '/v1/health') {
        sendJson(res, 200, {
          ok: true,
          service: 'hux-accounts',
          issuer: engine.issuer,
          assertionTtlSec: engine.assertionTtlSec,
          stats: engine.store.getStats(),
        });
        return;
      }

      // Public identity signing keys (ready to pin in hux-store's HUX_STORE_IDENTITY_KEYS_JSON)
      if (method === 'GET' && pathname === '/v1/keys/public') {
        sendJson(res, 200, {
          ok: true,
          issuer: engine.issuer,
          keys: engine.getPublicKeyDescriptors(),
        });
        return;
      }

      // Register a new Hux account
      if (method === 'POST' && pathname === '/v1/auth/register') {
        const body = await readJsonBody<{
          username: string;
          password: string;
          email?: string;
          displayName?: string;
          agentLabel?: string;
          deviceLabel?: string;
        }>(req);
        const result = await engine.register(body);
        if (!result.ok) {
          sendError(res, result.status, result.code, result.reason);
          return;
        }
        sendJson(res, 201, {
          ok: true,
          user: result.user,
          agent: result.agent,
          session: {
            sessionId: result.session.sessionId,
            defaultAgentId: result.session.defaultAgentId,
            deviceLabel: result.session.deviceLabel,
            expiresAt: result.session.expiresAt,
          },
          sessionToken: result.sessionToken,
        });
        return;
      }

      // Log in with username or email + password
      if (method === 'POST' && pathname === '/v1/auth/login') {
        const body = await readJsonBody<{
          identifier?: string;
          username?: string;
          email?: string;
          password: string;
          deviceLabel?: string;
        }>(req);
        const identifier = body.identifier ?? body.email ?? body.username ?? '';
        const result = await engine.login({
          identifier,
          password: body.password,
          deviceLabel: body.deviceLabel,
        });
        if (!result.ok) {
          sendError(res, result.status, result.code, result.reason);
          return;
        }
        sendJson(res, 200, {
          ok: true,
          user: result.user,
          agent: result.agent,
          session: {
            sessionId: result.session.sessionId,
            defaultAgentId: result.session.defaultAgentId,
            deviceLabel: result.session.deviceLabel,
            expiresAt: result.session.expiresAt,
          },
          sessionToken: result.sessionToken,
        });
        return;
      }

      // Internal outbox flush hook (bearer-protected, fails closed with 503 if unconfigured)
      if (method === 'POST' && pathname === '/v1/internal/outbox/flush') {
        if (!internalToken) {
          sendError(res, 503, 'INTERNAL_TOKEN_UNCONFIGURED', 'Set HUX_ACCOUNTS_INTERNAL_TOKEN to enable this route.');
          return;
        }
        const provided = extractBearer(req);
        if (!provided) {
          sendError(res, 401, 'INTERNAL_AUTH_REQUIRED', 'Valid internal bearer token required.');
          return;
        }
        if (!safeTokenEquals(provided, internalToken)) {
          sendError(res, 403, 'INTERNAL_AUTH_FORBIDDEN', 'Invalid internal bearer token.');
          return;
        }
        const flushed = await engine.flushPendingDeletions();
        sendJson(res, 200, { ok: true, ...flushed });
        return;
      }

      // Trusted server-to-server federated sync + ML-DSA-87 assertion exchange
      // (used by harnesses whose primary login is Supabase Auth or any future provider)
      if (method === 'POST' && pathname === '/v1/internal/assertions/exchange') {
        if (!internalToken) {
          sendError(res, 503, 'INTERNAL_TOKEN_UNCONFIGURED', 'Set HUX_ACCOUNTS_INTERNAL_TOKEN to enable this route.');
          return;
        }
        const provided = extractBearer(req);
        if (!provided) {
          sendError(res, 401, 'INTERNAL_AUTH_REQUIRED', 'Valid internal bearer token required.');
          return;
        }
        if (!safeTokenEquals(provided, internalToken)) {
          sendError(res, 403, 'INTERNAL_AUTH_FORBIDDEN', 'Invalid internal bearer token.');
          return;
        }
        const body = await readJsonBody<{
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
        }>(req);
        const exchanged = engine.exchangeFederatedAssertion(body);
        if (!exchanged.ok) {
          sendError(res, exchanged.status, exchanged.code, exchanged.reason);
          return;
        }
        sendJson(res, 200, {
          ok: true,
          user: exchanged.user,
          agent: exchanged.agent,
          ...exchanged.assertion,
        });
        return;
      }

      // Authenticated session routes
      const rawSession = extractBearer(req);
      if (!rawSession) {
        sendError(res, 401, 'SESSION_REQUIRED', 'Authorization: Bearer <sessionToken> header is required.');
        return;
      }
      const resolved = engine.store.resolveActiveSession(rawSession);
      if (!resolved) {
        sendError(res, 401, 'SESSION_INVALID', 'Session token is invalid, expired, or revoked.');
        return;
      }

      // Logout current session
      if (method === 'POST' && pathname === '/v1/auth/logout') {
        engine.store.revokeSession(resolved.session.sessionId);
        sendJson(res, 200, { ok: true, revoked: true });
        return;
      }

      // Read current account + agents
      if (method === 'GET' && pathname === '/v1/me') {
        const agents = engine.store.listAgentsForUser(resolved.user.userId);
        sendJson(res, 200, {
          ok: true,
          user: resolved.user,
          session: {
            sessionId: resolved.session.sessionId,
            defaultAgentId: resolved.session.defaultAgentId,
            deviceLabel: resolved.session.deviceLabel,
            expiresAt: resolved.session.expiresAt,
          },
          agents,
        });
        return;
      }

      // Update displayName / avatar metadata / preferences
      if (method === 'PATCH' && pathname === '/v1/me') {
        const body = await readJsonBody<{
          displayName?: string;
          avatarUrl?: string | null;
          avatarHash?: string | null;
          preferences?: Record<string, unknown>;
        }>(req);
        if (body.displayName !== undefined && (typeof body.displayName !== 'string' || !body.displayName.trim() || body.displayName.trim().length > 64)) {
          sendError(res, 400, 'INVALID_DISPLAY_NAME', 'displayName must be a non-empty string up to 64 characters.');
          return;
        }
        if (body.preferences !== undefined && (body.preferences === null || typeof body.preferences !== 'object' || Array.isArray(body.preferences))) {
          sendError(res, 400, 'INVALID_PREFERENCES', 'preferences must be a JSON object.');
          return;
        }
        const updated = engine.store.updateProfile({
          userId: resolved.user.userId,
          displayName: body.displayName?.trim(),
          avatarUrl: body.avatarUrl,
          avatarHash: body.avatarHash,
          preferences: body.preferences,
        });
        sendJson(res, 200, { ok: true, user: updated });
        return;
      }

      // Delete account (scrubs PII, revokes sessions/agents, notifies hux-store -> "abandoned")
      if (method === 'DELETE' && pathname === '/v1/me') {
        const body = await readJsonBody<{ confirmPassword?: string }>(req);
        const del = await engine.deleteAccountAndNotify({
          userId: resolved.user.userId,
          confirmPassword: body.confirmPassword ?? '',
        });
        if (!del.ok) {
          sendError(res, del.status, del.code, del.reason);
          return;
        }
        sendJson(res, 200, del);
        return;
      }

      // List user's agents
      if (method === 'GET' && pathname === '/v1/agents') {
        sendJson(res, 200, { ok: true, agents: engine.store.listAgentsForUser(resolved.user.userId) });
        return;
      }

      // Register a new harness/device agent
      if (method === 'POST' && pathname === '/v1/agents') {
        const body = await readJsonBody<{ label?: string }>(req);
        const label = typeof body.label === 'string' && body.label.trim() ? body.label.trim().slice(0, 64) : 'Harness Agent';
        const agent = engine.store.createAgent(resolved.user.userId, label);
        sendJson(res, 201, { ok: true, agent });
        return;
      }

      // Revoke an agent
      const agentDelMatch = /^\/v1\/agents\/([^/]+)$/.exec(pathname);
      if (method === 'DELETE' && agentDelMatch) {
        const agentId = decodeURIComponent(agentDelMatch[1]);
        const revoked = engine.store.revokeAgent(resolved.user.userId, agentId);
        if (!revoked) {
          sendError(res, 404, 'AGENT_NOT_FOUND', 'Active agent not found for this account.');
          return;
        }
        sendJson(res, 200, { ok: true, agentId, revoked: true });
        return;
      }

      // Mint short-lived ML-DSA-87 identity assertion for hux-store (or another Hux service)
      if (method === 'POST' && pathname === '/v1/assertions/issue') {
        const body = await readJsonBody<{
          audience?: string;
          agentId?: string;
          scope?: string[];
        }>(req);
        const issued = engine.issueAssertion({
          user: resolved.user,
          session: resolved.session,
          audience: body.audience,
          agentId: body.agentId,
          scope: body.scope,
        });
        if (!issued.ok) {
          sendError(res, issued.status, issued.code, issued.reason);
          return;
        }
        sendJson(res, 200, { ok: true, ...issued.assertion });
        return;
      }

      sendError(res, 404, 'ROUTE_NOT_FOUND', `Endpoint not found: ${method} ${pathname}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === 'Request body too large.') {
        sendError(res, 413, 'PAYLOAD_TOO_LARGE', msg);
        return;
      }
      const safeLog = msg
        .replace(/Headers\.set:\s*(["'])[\s\S]*?\1\s+is an invalid header value\.?/gi, 'Headers.set: "[REDACTED_HEADER_VALUE]" is an invalid header value.')
        .replace(/Bearer\s+[^\s"'`<>]+/gi, 'Bearer [REDACTED]')
        .replace(/hxs_[A-Za-z0-9_-]{12,}/g, '[REDACTED_SESSION_TOKEN]');
      console.error('[hux-accounts] internal error:', safeLog);
      sendError(res, 500, 'INTERNAL_ERROR', 'Accounts service encountered an internal error.');
    }
  });
}
