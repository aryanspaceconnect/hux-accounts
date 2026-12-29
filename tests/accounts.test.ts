import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  AccountsStore,
  HuxAccountsEngine,
  createAccountsHttpServer,
  generateMlDsa87Keypair,
  isValidAgentId,
  isValidUserId,
  isValidUsername,
} from '../src/index.ts';

function startTestAccountsServer(opts?: {
  huxStoreUrl?: string;
  huxStoreInternalToken?: string;
  internalToken?: string;
}) {
  const kp = generateMlDsa87Keypair();
  const store = new AccountsStore(':memory:');
  const engine = new HuxAccountsEngine({
    store,
    issuer: 'hux-accounts',
    assertionTtlSec: 120,
    signingKey: {
      kid: 'id-test-1',
      publicKeyB64: kp.publicKeyB64,
      secretKeyB64: kp.secretKeyB64,
    },
    huxStoreUrl: opts?.huxStoreUrl,
    huxStoreInternalToken: opts?.huxStoreInternalToken,
  });
  const server = createAccountsHttpServer(engine, { internalToken: opts?.internalToken });
  return { kp, store, engine, server };
}

test('Register, login (username/email), reserved usernames, weak password, and logout', async () => {
  const { server, store } = startTestAccountsServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    // Reject reserved username "abandoned"
    const resReserved = await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'abandoned', password: 'strongpassword123' }),
    });
    assert.equal(resReserved.status, 400);

    // Reject weak password
    const resWeak = await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'aryan_dev', password: 'short' }),
    });
    assert.equal(resWeak.status, 400);

    // Register cleanly
    const regRes = await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: 'aryan_dev',
        email: 'Aryan@Example.COM',
        password: 'supersecretpassword',
        displayName: 'Aryan',
      }),
    });
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as {
      ok: boolean;
      user: { userId: string; username: string; email: string; displayName: string; profileVersion: number };
      agent: { agentId: string };
      sessionToken: string;
    };
    assert.equal(regJson.ok, true);
    assert.equal(isValidUserId(regJson.user.userId), true);
    assert.equal(isValidAgentId(regJson.agent.agentId), true);
    assert.equal(isValidUsername(regJson.user.username), true);
    assert.equal(regJson.user.email, 'aryan@example.com');
    assert.ok(regJson.sessionToken.startsWith('hxs_'));

    // Duplicate username rejected
    const dupRes = await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'aryan_dev', password: 'anotherstrongpassword' }),
    });
    assert.equal(dupRes.status, 409);

    // Wrong password rejected
    const badLogin = await fetch(`${base}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: 'aryan@example.com', password: 'wrongpassword' }),
    });
    assert.equal(badLogin.status, 401);

    // Login with email works
    const loginRes = await fetch(`${base}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: 'aryan@example.com', password: 'supersecretpassword' }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { sessionToken: string };

    // Logout revokes session
    const outRes = await fetch(`${base}/v1/auth/logout`, {
      method: 'POST',
      headers: { authorization: `Bearer ${loginJson.sessionToken}` },
    });
    assert.equal(outRes.status, 200);
    const afterOut = await fetch(`${base}/v1/me`, {
      headers: { authorization: `Bearer ${loginJson.sessionToken}` },
    });
    assert.equal(afterOut.status, 401);

    // Original session still works for profile update
    const patchRes = await fetch(`${base}/v1/me`, {
      method: 'PATCH',
      headers: {
        authorization: `Bearer ${regJson.sessionToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ displayName: 'Aryan D', preferences: { theme: 'dark' } }),
    });
    assert.equal(patchRes.status, 200);
    const patchJson = (await patchRes.json()) as { user: { displayName: string; profileVersion: number; preferences: Record<string, unknown> } };
    assert.equal(patchJson.user.displayName, 'Aryan D');
    assert.equal(patchJson.user.profileVersion, 2);
    assert.equal(patchJson.user.preferences.theme, 'dark');
  } finally {
    server.close();
    store.close();
  }
});

test('Multi-agent registry, ML-DSA-87 assertion verification, and cross-user agent isolation', async () => {
  const { server, store, kp } = startTestAccountsServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    // Public keys endpoint returns PinnedPublicKey descriptor
    const keysRes = await (await fetch(`${base}/v1/keys/public`)).json() as {
      keys: Array<{ role: string; kid: string; sigAlg: string; publicKeyB64: string; fingerprint: string; status: string }>;
    };
    assert.equal(keysRes.keys.length, 1);
    assert.equal(keysRes.keys[0].role, 'identity');
    assert.equal(keysRes.keys[0].sigAlg, 'ML-DSA-87');
    assert.equal(keysRes.keys[0].publicKeyB64, kp.publicKeyB64);

    // Register Alice and Bob
    const alice = await (await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'alice_one', password: 'alicepassword123' }),
    })).json() as { user: { userId: string }; sessionToken: string };

    const bob = await (await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'bob_two', password: 'bobpassword1234' }),
    })).json() as { agent: { agentId: string }; sessionToken: string };

    // Alice adds a second agent
    const agtRes = await fetch(`${base}/v1/agents`, {
      method: 'POST',
      headers: { authorization: `Bearer ${alice.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ label: 'Phone Harness' }),
    });
    assert.equal(agtRes.status, 201);
    const agtJson = (await agtRes.json()) as { agent: { agentId: string } };

    // Alice CANNOT mint an assertion for Bob's agent
    const crossRes = await fetch(`${base}/v1/assertions/issue`, {
      method: 'POST',
      headers: { authorization: `Bearer ${alice.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ agentId: bob.agent.agentId }),
    });
    assert.equal(crossRes.status, 404);

    // Alice mints assertion for her new agent
    const issueRes = await fetch(`${base}/v1/assertions/issue`, {
      method: 'POST',
      headers: { authorization: `Bearer ${alice.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ audience: 'hux-store', agentId: agtJson.agent.agentId }),
    });
    assert.equal(issueRes.status, 200);
    const issued = (await issueRes.json()) as {
      alg: string;
      kid: string;
      token: string;
      headers: Record<string, string>;
    };
    assert.equal(issued.alg, 'ML-DSA-87');
    assert.equal(issued.kid, 'id-test-1');
    assert.equal(issued.headers['X-Hux-Identity'], issued.token);

    // Verify token offline with raw ML-DSA-87 public key (same check hux-store runs!)
    const [payloadB64, sigB64] = issued.token.split('.');
    const msgBytes = new Uint8Array(Buffer.from(payloadB64, 'base64url'));
    const sigBytes = new Uint8Array(Buffer.from(sigB64, 'base64url'));
    const pubKey = new Uint8Array(Buffer.from(kp.publicKeyB64, 'base64'));
    assert.equal(ml_dsa87.verify(sigBytes, msgBytes, pubKey), true);
    const claims = JSON.parse(Buffer.from(msgBytes).toString('utf8')) as Record<string, unknown>;
    assert.equal(claims.iss, 'hux-accounts');
    assert.equal(claims.aud, 'hux-store');
    assert.equal(claims.usr, alice.user.userId);
    assert.equal(claims.agt, agtJson.agent.agentId);
    assert.equal(claims.username, 'alice_one');

    // Revoking agent blocks future assertions
    const revRes = await fetch(`${base}/v1/agents/${agtJson.agent.agentId}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${alice.sessionToken}` },
    });
    assert.equal(revRes.status, 200);
    const afterRev = await fetch(`${base}/v1/assertions/issue`, {
      method: 'POST',
      headers: { authorization: `Bearer ${alice.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ agentId: agtJson.agent.agentId }),
    });
    assert.equal(afterRev.status, 403);
  } finally {
    server.close();
    store.close();
  }
});

test('DELETE /v1/me notifies hux-store internal webhook, queues outbox on failure, and flushes on retry', async () => {
  let failWebhook = true;
  const received: Array<{ auth: string | undefined; ownerUserId: string }> = [];
  const mockStore = http.createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/v1/internal/accounts/deleted') {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { ownerUserId: string };
      if (failWebhook) {
        res.writeHead(503);
        res.end('sleeping');
        return;
      }
      received.push({ auth: req.headers.authorization, ownerUserId: body.ownerUserId });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, abandonedCount: 2 }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => mockStore.listen(0, '127.0.0.1', r));
  const storeAddr = mockStore.address();
  assert.ok(storeAddr && typeof storeAddr === 'object');

  const { server, store } = startTestAccountsServer({
    huxStoreUrl: `http://127.0.0.1:${storeAddr.port}`,
    huxStoreInternalToken: 'int_shared_secret',
    internalToken: 'acc_flush_secret',
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const reg = await (await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'charlie_del', email: 'c@example.com', password: 'deletepassword99' }),
    })).json() as { user: { userId: string }; sessionToken: string };

    // Wrong confirm password refused
    const badDel = await fetch(`${base}/v1/me`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${reg.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ confirmPassword: 'wrong' }),
    });
    assert.equal(badDel.status, 403);

    // Store is returning 503 -> account still deleted immediately & outbox queued!
    const delRes = await fetch(`${base}/v1/me`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${reg.sessionToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ confirmPassword: 'deletepassword99' }),
    });
    assert.equal(delRes.status, 200);
    const delJson = (await delRes.json()) as { ok: boolean; storeNotified: boolean };
    assert.equal(delJson.ok, true);
    assert.equal(delJson.storeNotified, false);
    assert.equal(store.getStats().pendingDeletions, 1);

    // Deleted session is immediately invalid
    const meAfter = await fetch(`${base}/v1/me`, {
      headers: { authorization: `Bearer ${reg.sessionToken}` },
    });
    assert.equal(meAfter.status, 401);

    // Username stays locked in reserved_usernames so nobody can impersonate deleted user
    const reReg = await fetch(`${base}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'charlie_del', password: 'newpassword12345' }),
    });
    assert.equal(reReg.status, 409);

    // Outbox flush requires internal token
    const flushNoAuth = await fetch(`${base}/v1/internal/outbox/flush`, { method: 'POST' });
    assert.equal(flushNoAuth.status, 401);

    // Store wakes up -> flush delivers deletion notification
    failWebhook = false;
    const flushRes = await fetch(`${base}/v1/internal/outbox/flush`, {
      method: 'POST',
      headers: { authorization: 'Bearer acc_flush_secret' },
    });
    assert.equal(flushRes.status, 200);
    const flushJson = (await flushRes.json()) as { attempted: number; delivered: number; remaining: number };
    assert.equal(flushJson.delivered, 1);
    assert.equal(flushJson.remaining, 0);
    assert.equal(received.length, 1);
    assert.equal(received[0].auth, 'Bearer int_shared_secret');
    assert.equal(received[0].ownerUserId, reg.user.userId);
  } finally {
    server.close();
    mockStore.close();
    store.close();
  }
});

test('POST /v1/internal/assertions/exchange syncs federated user/email/agent and mints ML-DSA-87 assertion', async () => {
  const { server, store, kp } = startTestAccountsServer({ internalToken: 'acc_exchange_secret' });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const usr = 'usr_01j00000000000000000000010';
    const agt = 'agt_01j00000000000000000000010';
    const body = {
      userId: usr,
      agentId: agt,
      username: 'aryan_supa',
      email: 'Aryan@Hux.Dev',
      displayName: 'Aryan',
      authProvider: 'supabase',
      authSubject: 'supa-uuid-1234',
      audience: 'hux-store',
    };

    // Unauthenticated & bad token rejected
    const noAuth = await fetch(`${base}/v1/internal/assertions/exchange`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(noAuth.status, 401);

    const badAuth = await fetch(`${base}/v1/internal/assertions/exchange`, {
      method: 'POST',
      headers: { authorization: 'Bearer wrong', 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(badAuth.status, 403);

    // Valid exchange creates mirrored account + email + agent and mints ML-DSA-87 assertion
    const okRes = await fetch(`${base}/v1/internal/assertions/exchange`, {
      method: 'POST',
      headers: { authorization: 'Bearer acc_exchange_secret', 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(okRes.status, 200);
    const exchanged = (await okRes.json()) as {
      ok: boolean;
      user: { userId: string; username: string; email: string; authProvider: string; authSubject: string };
      agent: { agentId: string };
      alg: string;
      token: string;
    };
    assert.equal(exchanged.ok, true);
    assert.equal(exchanged.user.userId, usr);
    assert.equal(exchanged.user.username, 'aryan_supa');
    assert.equal(exchanged.user.email, 'aryan@hux.dev');
    assert.equal(exchanged.user.authProvider, 'supabase');
    assert.equal(exchanged.user.authSubject, 'supa-uuid-1234');
    assert.equal(exchanged.agent.agentId, agt);
    assert.equal(exchanged.alg, 'ML-DSA-87');

    // Verify minted token offline with raw ML-DSA-87 public key
    const [pB64, sB64] = exchanged.token.split('.');
    const valid = ml_dsa87.verify(
      new Uint8Array(Buffer.from(sB64, 'base64url')),
      new Uint8Array(Buffer.from(pB64, 'base64url')),
      new Uint8Array(Buffer.from(kp.publicKeyB64, 'base64'))
    );
    assert.equal(valid, true);

    // Second user cannot hijack aryan_supa's username or agentId
    const hijackRes = await fetch(`${base}/v1/internal/assertions/exchange`, {
      method: 'POST',
      headers: { authorization: 'Bearer acc_exchange_secret', 'content-type': 'application/json' },
      body: JSON.stringify({
        userId: 'usr_01j00000000000000000000099',
        agentId: 'agt_01j00000000000000000000099',
        username: 'aryan_supa',
      }),
    });
    assert.equal(hijackRes.status, 409);

    const hijackAgt = await fetch(`${base}/v1/internal/assertions/exchange`, {
      method: 'POST',
      headers: { authorization: 'Bearer acc_exchange_secret', 'content-type': 'application/json' },
      body: JSON.stringify({
        userId: 'usr_01j00000000000000000000099',
        agentId: agt,
        username: 'other_person',
      }),
    });
    assert.equal(hijackAgt.status, 409);
  } finally {
    server.close();
    store.close();
  }
});
