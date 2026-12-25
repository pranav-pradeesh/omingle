/*
 * Multi-node cluster test (requires REDIS_URL; uses one Redis prefix per run).
 *
 * Starts TWO independent Omingle backend processes connected to the same Redis
 * and proves that shared state + Socket.IO Redis adapter work across nodes:
 *   - username reservation is unique across nodes (case-insensitive) + suggestions
 *   - matchmaking pairs users connected to different nodes
 *   - E2E key exchange + encrypted message relay cross nodes
 *   - Next re-queues both members across nodes
 *   - 3 unique reports across nodes ban + disconnect the target on the other node
 *
 * Run:  REDIS_URL=rediss://... npm run test:cluster
 * Keys created under REDIS_PREFIX are deleted at the end.
 */
'use strict';
const { spawn } = require('child_process');
const path = require('path');
const assert = require('assert');
const { webcrypto } = require('crypto');
const { io } = require('socket.io-client');
const { createClient } = require('redis');

const REDIS_URL = String(process.env.REDIS_URL || '').trim();
if (!REDIS_URL) {
  console.error('test:cluster needs REDIS_URL (e.g. Redis Cloud/Upstash URL or redis://localhost:6379)');
  process.exit(2);
}
const PREFIX = String(process.env.REDIS_PREFIX || `omingle:test:cluster:${Date.now()}:`);
const PORTS = [3131, 3132];
const URLS = PORTS.map((p) => `http://127.0.0.1:${p}`);
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';

const subtle = webcrypto.subtle;
const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);
const b64e = (buf) => Buffer.from(buf).toString('base64');
const b64d = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) { bits += 8; continue; }
    let n = 0; for (let m = 0x80; m && !(byte & m); m >>= 1) n++;
    return bits + n;
  }
  return bits;
}
async function solve(nonce, difficulty) {
  const target = nonce + ':';
  let x = 0;
  for (;;) {
    const ps = [];
    for (let i = 0; i < 48; i++) ps.push(subtle.digest('SHA-256', enc(target + (x + i))));
    const hs = await Promise.all(ps);
    for (let i = 0; i < hs.length; i++) if (leadingZeroBits(new Uint8Array(hs[i])) >= difficulty) return x + i;
    x += 48;
  }
}
const once = (s, evt, ms = 7000) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error(`timeout waiting for "${evt}"`)), ms);
  s.once(evt, (p) => { clearTimeout(t); resolve(p); });
});

function rawConnect(nodeIndex) {
  return new Promise((resolve, reject) => {
    const s = io(URLS[nodeIndex], {
      transports: ['websocket'], extraHeaders: { 'user-agent': UA }, reconnection: false, forceNew: true,
    });
    // Register immediately: the server sends `challenge` right after connecting.
    s._challenge = new Promise((res) => s.once('challenge', res));
    s.on('connect', () => resolve(s));
    s.on('connect_error', (e) => reject(new Error(`connect_error node${nodeIndex + 1}: ${e.message}`)));
  });
}
async function verifiedConnect(nodeIndex) {
  const s = await rawConnect(nodeIndex);
  const chal = await s._challenge;
  const ok = once(s, 'hello-ok');
  s.emit('hello', { nonce: chal.nonce, x: await solve(chal.nonce, chal.difficulty) });
  await ok;
  await sleep(1750); // server enforces a human-scale pause before the first search
  return s;
}
function claim(sock, username) {
  const p = once(sock, 'username-status');
  sock.emit('username-claim', { username });
  return p;
}
const findPayload = (over = {}) => ({
  username: 'Alice', age: 25, bio: 'hi', gender: 'woman', seeking: 'men',
  interests: ['music', 'movies'], mode: 'text', section: 'moderated', ...over,
});

const pairCtx = (a, b) => `omingle-v1|${[a, b].sort().join('|')}`;
async function newPair() {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = b64e(new Uint8Array(await subtle.exportKey('spki', kp.publicKey)));
  return { priv: kp.privateKey, pub };
}
async function derive(myPriv, peerPubB64) {
  const pub = await subtle.importKey('spki', b64d(peerPubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: pub }, myPriv, 256);
  const hk = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc('omingle-salt-v1'), info: enc('omingle-key-v1') },
    hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

async function cleanupRedis(prefix) {
  const c = createClient({ url: REDIS_URL, socket: { connectTimeout: 15000 } });
  c.on('error', () => {});
  await c.connect();
  let cursor = '0';
  let removed = 0;
  do {
    const res = await c.scan(cursor, { MATCH: prefix + '*', COUNT: 200 });
    cursor = String(res.cursor);
    if (res.keys && res.keys.length) { await c.del(res.keys); removed += res.keys.length; }
  } while (cursor !== '0');
  try { await c.quit(); } catch {}
  return removed;
}

async function main() {
  const nodes = [];
  const startNode = (port, i) => {
    const proc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
      env: {
        ...process.env,
        PORT: String(port),
        REDIS_URL,
        REDIS_PREFIX: PREFIX,
        POW_DIFFICULTY: '12',
        ALLOWED_ORIGINS: '*',
        MAX_QUEUE: '100',
        MATCH_SAMPLE: '16',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    proc.stdout.on('data', (d) => { log += d; });
    proc.stderr.on('data', (d) => { log += d; });
    nodes.push({ proc, getLog: () => log });
    return nodes.length - 1;
  };
  const stopAll = () => { for (const n of nodes) { try { n.proc.kill(); } catch {} } };
  process.on('exit', stopAll);

  const sockets = [];
  const connect = async (nodeIndex) => { const s = await verifiedConnect(nodeIndex); sockets.push(s); return s; };

  let errorLogged = false;
  try {
    startNode(PORTS[0], 0);
    startNode(PORTS[1], 1);

    for (let i = 0; i < 2; i++) {
      let up = false;
      for (let t = 0; t < 60 && !up; t++) {
        try {
          const r = await fetch(`${URLS[i]}/healthz`);
          if (r.ok) { const j = await r.json(); up = j.ok === true && j.realtime === 'redis'; }
        } catch {}
        if (!up) await sleep(250);
      }
      assert(up, `node ${i + 1} did not become healthy in redis mode`);
    }
    console.log('✓ two backend nodes up on the same Redis state (mode=redis)');

    /* ── 1. usernames across nodes ── */
    const [A, B] = await Promise.all([connect(0), connect(1)]);
    let st = await claim(A, 'Rahul');
    assert.strictEqual(st.available, true, 'Rahul should be free');
    assert.strictEqual(st.claimed, true);

    st = await claim(B, 'rahul');
    assert.strictEqual(st.available, false, 'case-insensitive duplicate must be rejected');
    assert(st.taken.includes('Rahul'), `taken list should show Rahul, got: ${JSON.stringify(st.taken)}`);
    assert(st.suggestions.some((s) => s.toLowerCase() === 'rahul_2'), `expected suggestion rahul_2, got: ${JSON.stringify(st.suggestions)}`);

    st = await claim(B, st.suggestions[0]);
    assert.strictEqual(st.available, true, 'suggestion should be claimable');

    st = await claim(A, 'Alice');
    assert.strictEqual(st.available, true);
    st = await claim(B, 'Rahul'); // A released Rahul by switching to Alice
    assert.strictEqual(st.available, true, 'released username should become free');
    st = await claim(B, 'Bob');
    assert.strictEqual(st.available, true);
    console.log('✓ usernames unique across nodes (case-insensitive), taken list + suggestions shown, release works');

    // Duplicate username rejected server-side on find
    const dupStatus = once(B, 'username-status');
    const dupErr = once(B, 'error-msg');
    B.emit('find', findPayload({ username: 'alice', age: 28, gender: 'man', seeking: 'women', interests: ['movies', 'travel'] }));
    const [dupSt, dupE] = await Promise.all([dupStatus, dupErr]);
    assert.strictEqual(dupSt.available, false);
    assert.strictEqual(dupE.code, 'USERNAME_TAKEN');
    console.log('✓ find with a taken username is rejected with suggestions');

    /* ── 2. cross-node matchmaking ── */
    const matchA = once(A, 'matched');
    const matchB = once(B, 'matched');
    A.emit('find', findPayload({ username: 'Alice', age: 25, interests: ['music', 'movies'] }));
    B.emit('find', findPayload({ username: 'Bob', age: 28, gender: 'man', seeking: 'women', interests: ['movies', 'travel'] }));
    const [mA, mB] = await Promise.all([matchA, matchB]);
    assert.strictEqual(mA.partner.username, 'Bob');
    assert.deepStrictEqual(mA.partner.shared, ['movies']);
    assert.strictEqual(mB.partner.username, 'Alice');
    assert.deepStrictEqual(mB.partner.shared, ['movies']);
    assert.deepStrictEqual(mA.peers.map((p) => p.id), [B.id]);
    assert.deepStrictEqual(mB.peers.map((p) => p.id), [A.id]);
    console.log('✓ users on different nodes are matched and profiles/shared interests delivered');

    /* ── 3. cross-node E2E key exchange + ciphertext relay ── */
    const keyA = await newPair();
    const keyB = await newPair();
    const gotByB = once(B, 'enc-key');
    A.emit('enc-key', { key: keyA.pub });
    const fromA = await gotByB;
    assert.strictEqual(fromA.from, A.id);
    const gotByA = once(A, 'enc-key');
    B.emit('enc-key', { key: keyB.pub });
    const fromB = await gotByA;
    assert.strictEqual(fromB.from, B.id);

    const aesA = await derive(keyA.priv, fromB.key);
    const aesB = await derive(keyB.priv, fromA.key);
    const obj = { text: 'across nodes secretly', ts: Date.now() };
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: enc(pairCtx(A.id, B.id)) }, aesA, enc(JSON.stringify(obj))
    ));
    const frame = new Uint8Array(12 + ct.length); frame.set(iv, 0); frame.set(ct, 12);
    const payload = b64e(frame);
    const msgP = once(B, 'message');
    A.emit('message', { recipients: { [B.id]: payload } });
    const msg = await msgP;
    assert.strictEqual(msg.from, A.id);
    const rawMsg = b64d(msg.data);
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: rawMsg.slice(0, 12), additionalData: enc(pairCtx(msg.from, B.id)) },
      aesB, rawMsg.slice(12)
    );
    assert.strictEqual(JSON.parse(dec(new Uint8Array(pt))).text, 'across nodes secretly');
    console.log('✓ enc-key + encrypted message relayed across nodes (server only sees ciphertext)');

    /* ── 4. Next re-queues both members across nodes ── */
    const nextA = once(A, 'searching');
    const nextB = once(B, 'searching');
    A.emit('next');
    await Promise.all([nextA, nextB]);
    let rematched = false;
    A.once('matched', () => { rematched = true; });
    B.once('matched', () => { rematched = true; });
    await sleep(700);
    assert.strictEqual(rematched, false, 'recent pair cooldown must prevent instant rematch');
    const stoppedA = once(A, 'stopped');
    A.emit('stop');
    await stoppedA;
    console.log('✓ Next atomically re-queues both members across nodes (recent-pair cooldown respected)');
    A.close(); B.close();
    await sleep(500);

    /* ── 5. reports across nodes ── */
    const T = await connect(0);
    const [R1, R2, R3] = await Promise.all([connect(1), connect(1), connect(1)]);
    const reporters = [R1, R2, R3];
    const rNames = ['RepOne', 'RepTwo', 'RepThree'];
    for (let i = 0; i < 3; i++) {
      const s = await claim(reporters[i], rNames[i]);
      assert.strictEqual(s.available, true, `${rNames[i]} should be free`);
    }
    for (let i = 0; i < 3; i++) {
      const R = reporters[i];
      const tMatch = once(T, 'matched');
      const rMatch = once(R, 'matched');
      T.emit('find', findPayload({ username: 'Target', age: 30, gender: 'man', seeking: 'women', interests: [] }));
      R.emit('find', findPayload({ username: rNames[i], age: 26, gender: 'woman', seeking: 'men', interests: [] }));
      await Promise.all([tMatch, rMatch]);

      const ack = once(R, 'report-ack');
      const tGot = once(T, i < 2 ? 'stranger-left' : 'banned');
      R.emit('report', {});
      await ack;
      const evt = await tGot;
      if (i < 2) assert.ok(evt && typeof evt === 'object');
      else assert.ok(evt.until > Date.now(), 'third report should carry ban expiry');
      await sleep(900); // allow the per-socket find debounce before the target searches again
    }
    // Redis adapter disconnectSockets(true) must close the target socket on the OTHER node.
    for (let i = 0; i < 20 && T.connected; i++) await sleep(150);
    assert.strictEqual(T.connected, false, 'third report must disconnect the target across nodes');
    console.log('✓ reports relay across nodes; 3 unique reports ban + disconnect the target on the other node');

    for (const s of sockets) { try { s.close(); } catch {} }
    await sleep(400);
    const removed = await cleanupRedis(PREFIX).catch((e) => { console.warn('cleanup skipped:', e.message); return 0; });
    console.log(`\nALL CLUSTER TESTS PASSED (cleaned ${removed} Redis keys under ${PREFIX}*)`);
  } catch (e) {
    if (!errorLogged) {
      errorLogged = true;
      console.error('--- node 1 log ---\n' + nodes[0].getLog());
      if (nodes[1]) console.error('--- node 2 log ---\n' + nodes[1].getLog());
    }
    throw e;
  } finally {
    stopAll();
  }
}

main().catch(async (e) => {
  console.error('CLUSTER TEST FAILED:', e && e.stack ? e.stack : e);
  try { await cleanupRedis(PREFIX); } catch {}
  process.exitCode = 1;
});
