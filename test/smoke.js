/*
 * End-to-end smoke test: PoW handshake, 18+ gate, matchmaking, E2E encryption,
 * report flow. Run: npm test  (requires devDependency socket.io-client).
 */
const { spawn } = require('child_process');
const path = require('path');
const assert = require('assert');
const { webcrypto } = require('crypto');
const { io } = require('socket.io-client');
const { scoreMatch } = require('../lib/matching');

const subtle = webcrypto.subtle;
const PORT = 3107;
const URL = `http://127.0.0.1:${PORT}`;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);
const b64e = (buf) => Buffer.from(buf).toString('base64');
const b64d = (s) => new Uint8Array(Buffer.from(s, 'base64'));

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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const once = (s, evt, ms = 5000) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error(`timeout waiting for "${evt}"`)), ms);
  s.once(evt, (p) => { clearTimeout(t); resolve(p); });
});
// Wait for an event that matches a predicate (other same-name events are ignored).
const onceWhere = (s, evt, pred, ms = 7000) => new Promise((resolve, reject) => {
  const h = (p) => { if (pred(p)) { clearTimeout(t); s.off(evt, h); resolve(p); } };
  const t = setTimeout(() => { s.off(evt, h); reject(new Error(`timeout waiting for "${evt}" matching condition`)); }, ms);
  s.on(evt, h);
});

function rawConnect() {
  return new Promise((resolve, reject) => {
    const s = io(URL, { transports: ['websocket'], extraHeaders: { 'user-agent': UA }, reconnection: false });
    // Register immediately: the server sends `challenge` right after connecting.
    s._challenge = new Promise((res) => s.once('challenge', res));
    s.on('connect', () => resolve(s));
    s.on('connect_error', (e) => reject(new Error('connect_error: ' + e.message)));
  });
}
async function verifiedConnect() {
  const s = await rawConnect();
  const chal = await s._challenge;
  const ok = once(s, 'hello-ok');
  const adm = once(s, 'admission');
  const st = once(s, 'online-stats');
  s.emit('hello', { nonce: chal.nonce, x: await solve(chal.nonce, chal.difficulty) });
  const [, , firstStats] = await Promise.all([adm, ok, st]); // admission + live stats before returning
  s._firstStats = firstStats;
  await sleep(1750); // server enforces a human-scale pause before the first search
  return s;
}
function claim(sock, username) {
  const p = once(sock, 'username-status');
  sock.emit('username-claim', { username });
  return p;
}
// Verify and also capture the server's admission-queue decision (hello-ok + admission).
async function verifiedConnectFull() {
  const s = await rawConnect();
  const chal = await s._challenge;
  const ok = once(s, 'hello-ok');
  const adm = once(s, 'admission');
  s.emit('hello', { nonce: chal.nonce, x: await solve(chal.nonce, chal.difficulty) });
  const [admission] = await Promise.all([adm, ok]);
  return { s, admission };
}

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
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc('omingle-salt-v1'), info: enc('omingle-key-v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function main() {
  // 0) strict gender preference: only mutual choices can connect; waiting never widens
  const longAgo = Date.now() - 10 * 60 * 1000;
  const prof = (over = {}) => ({ gender: 'man', seeking: 'women', interests: [], joinedAt: Date.now(), ...over });
  assert(scoreMatch(prof({ gender: 'woman', seeking: 'men' }), prof(), Date.now()) > 0, 'mutual choice must score');
  assert(scoreMatch(prof({ gender: 'woman', seeking: 'everyone' }), prof(), Date.now()) > 0, 'choosing Everyone accepts all genders');
  assert.strictEqual(
    scoreMatch(prof({ seeking: 'women' }), prof({ gender: 'man', seeking: 'men', joinedAt: longAgo }), Date.now()),
    -1, 'one-way acceptance must not override the other user\'s choice, even after waiting'
  );
  assert.strictEqual(
    scoreMatch(prof({ seeking: 'women', joinedAt: longAgo }), prof({ gender: 'man', seeking: 'men', joinedAt: longAgo }), Date.now()),
    -1, 'two non-matching gender choices never connect even after long waits'
  );
  assert.strictEqual(
    scoreMatch(prof({ gender: 'woman', seeking: 'women', joinedAt: longAgo }), prof({ seeking: 'everyone', joinedAt: longAgo }), Date.now()),
    -1, 'a woman-seeking-women user must never be auto-widened to a man'
  );
  console.log('✓ strict gender match: only mutual choices connect; waiting never widens to other genders');

  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      ...process.env,
      PORT: String(PORT), POW_DIFFICULTY: '12', ALLOWED_ORIGINS: '*',
      // Active-slot cap 3 (A, B, C below) + waiting room of 1, so queue behaviour is testable.
      MAX_ACTIVE_USERS: '3', MAX_WAITING_USERS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let srvLog = '';
  srv.stdout.on('data', (d) => { srvLog += d; });
  srv.stderr.on('data', (d) => { srvLog += d; });
  const stop = () => { try { srv.kill(); } catch {} };
  process.on('exit', stop);

  try {
    // wait for health
    let up = false;
    for (let i = 0; i < 40 && !up; i++) {
      try { const r = await fetch(`${URL}/healthz`); up = r.ok; } catch { await new Promise((r) => setTimeout(r, 250)); }
    }
    assert(up, 'server did not start: ' + srvLog);

    // 1) unverified socket cannot search (PoW gate)
    const raw = await rawConnect();
    let leakedMatch = false;
    raw.on('matched', () => { leakedMatch = true; });
    raw.emit('find', { username: 'Bot', age: 20, gender: 'man', seeking: 'women', interests: [], mode: 'text', section: 'moderated' });
    await new Promise((r) => setTimeout(r, 900));
    assert.strictEqual(leakedMatch, false, 'unverified socket must not be matched');
    raw.close();
    console.log('✓ proof-of-work gate blocks unverified clients');

    // 2) under-18 rejected server-side
    const A = await verifiedConnect();
    const B = await verifiedConnect();
    assert(A._firstStats && A._firstStats.online === 1, `A first stats should report 1 online, got ${JSON.stringify(A._firstStats)}`);
    assert(B._firstStats && B._firstStats.online === 2, `B first stats should report 2 online, got ${JSON.stringify(B._firstStats)}`);
    assert(B._firstStats.you && B._firstStats.you.gender === null, 'own gender must be null before first search');
    console.log('✓ live online stats: admitted connection count pushed on hello');
    const errP = once(A, 'error-msg');
    A.emit('find', { username: 'Kid', age: 15, gender: 'man', seeking: 'women', interests: [], mode: 'text', section: 'moderated' });
    const err = await errP;
    assert(/18/.test(err.message), 'expected 18+ error, got: ' + err.message);
    console.log('✓ under-18 profile rejected server-side');

    // 3) active usernames are unique (case-insensitive) + taken list / suggestions
    let st = await claim(A, 'Alice');
    assert.strictEqual(st.available, true, 'Alice should be free');
    assert.strictEqual(st.claimed, true);
    st = await claim(B, 'alice');
    assert.strictEqual(st.available, false, 'case-insensitive duplicate must be rejected');
    assert.strictEqual(st.reason, 'taken');
    assert(st.taken.includes('Alice'), `taken list should include Alice, got: ${JSON.stringify(st.taken)}`);
    assert(st.suggestions.some((s) => s.toLowerCase() === 'alice_2'), `expected suggestion alice_2, got: ${JSON.stringify(st.suggestions)}`);
    st = await claim(B, st.suggestions[0]);
    assert.strictEqual(st.available, true, 'suggested username must be claimable');
    st = await claim(A, 'Alicia');
    assert.strictEqual(st.available, true, 'switching username should work');
    st = await claim(B, 'Alice');
    assert.strictEqual(st.available, true, 'released username must become free');
    st = await claim(B, 'Bob');
    assert.strictEqual(st.available, true);
    console.log('✓ active usernames unique case-insensitively; release + suggestions work');

    // 4) duplicate username rejected on find + matchmaking by gender fit & shared interests
    const dupStatusP = once(B, 'username-status');
    const dupErrP = once(B, 'error-msg');
    A.emit('find', { username: 'Alice', age: 25, bio: 'hi', gender: 'woman', seeking: 'men', interests: ['music', 'movies'], mode: 'text', section: 'moderated' });
    await sleep(300); // A has reserved Alice and is waiting in the queue
    B.emit('find', { username: 'alice', age: 28, bio: 'yo', gender: 'man', seeking: 'women', interests: ['movies', 'travel'], mode: 'text', section: 'moderated' });
    const [dupSt, dupErr] = await Promise.all([dupStatusP, dupErrP]);
    assert.strictEqual(dupErr.code, 'USERNAME_TAKEN');
    assert.strictEqual(dupSt.available, false);
    assert(dupSt.taken.includes('Alice'));
    assert(dupSt.suggestions.some((s) => s.toLowerCase() === 'alice_2'));
    console.log('✓ duplicate username rejected server-side on find, with taken names + suggestions');

    const matchA = once(A, 'matched');
    const matchB = once(B, 'matched');
    B.emit('find', { username: 'Bob', age: 28, bio: 'yo', gender: 'man', seeking: 'women', interests: ['movies', 'travel'], mode: 'text', section: 'moderated' });
    const [mA, mB] = await Promise.all([matchA, matchB]);
    assert.strictEqual(mA.partner.username, 'Bob');
    assert.strictEqual(mA.partner.age, 28);
    assert.deepStrictEqual(mA.partner.shared, ['movies']);
    assert.strictEqual(mB.partner.username, 'Alice');
    assert.deepStrictEqual(mB.partner.shared, ['movies']);
    assert.deepStrictEqual(mA.peers.map((p) => p.id), [B.id]);
    assert.deepStrictEqual(mB.peers.map((p) => p.id), [A.id]);
    console.log('✓ matched by gender fit + shared interests, profile shared');

    // live stats periodic push now includes the genders of users who searched
    const stGender = await onceWhere(A, 'online-stats', (p) => p.byGender && p.byGender.woman >= 1 && p.byGender.man >= 1, 7000);
    assert(stGender.online >= 2, 'online count should include both matched users');
    assert(stGender.you && stGender.you.gender === 'woman', 'own gender flag should reflect the stored profile');
    console.log('✓ live online stats: gender breakdown + own-gender flag update live');

    // 4) E2E encrypted relay: server sees ciphertext only, peer decrypts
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
    const obj = { text: 'hello secret', ts: Date.now() };
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(pairCtx(A.id, B.id)) }, aesA, enc(JSON.stringify(obj))));
    const frame = new Uint8Array(12 + ct.length); frame.set(iv, 0); frame.set(ct, 12);
    const payload = b64e(frame);
    assert(!Buffer.from(payload, 'base64').toString('latin1').includes('hello secret'), 'payload must not contain plaintext');

    const msgP = once(B, 'message');
    A.emit('message', { recipients: { [B.id]: payload } });
    const msg = await msgP;
    assert.strictEqual(msg.from, A.id);
    const rawMsg = b64d(msg.data);
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: rawMsg.slice(0, 12), additionalData: enc(pairCtx(msg.from, B.id)) }, aesB, rawMsg.slice(12));
    const decoded = JSON.parse(dec(new Uint8Array(pt)));
    assert.strictEqual(decoded.text, 'hello secret');
    console.log('✓ text relayed as ciphertext only; peer decrypts with pairwise ECDH key');

    // 5) report flow
    const ack = once(B, 'report-ack');
    const left = once(A, 'stranger-left');
    B.emit('report', {});
    await Promise.all([ack, left]);
    console.log('✓ report disconnects reporter and notifies reported user');

    // 6) spy mode: asker with a question gets two discussants (no question needed)
    const C = await verifiedConnect();
    const spyA = once(A, 'matched');
    const spyB = once(B, 'matched');
    const spyC = once(C, 'matched');
    A.emit('find', { username: 'Alice', age: 25, bio: 'hi', gender: 'woman', seeking: 'everyone', interests: [], mode: 'spy', section: 'moderated', question: 'Pineapple on pizza?' });
    await sleep(250);
    B.emit('find', { username: 'Bob', age: 28, bio: 'yo', gender: 'man', seeking: 'women', interests: [], mode: 'spy', section: 'moderated' });
    await sleep(250);
    C.emit('find', { username: 'Carol', age: 26, bio: 'hey', gender: 'woman', seeking: 'men', interests: [], mode: 'spy', section: 'moderated', question: '' });
    const [sA, sB, sC] = await Promise.all([spyA, spyB, spyC]);
    assert.strictEqual(sA.mode, 'spy');
    assert.strictEqual(sA.role, 'spy');
    assert.strictEqual(sA.question, 'Pineapple on pizza?');
    assert.deepStrictEqual(new Set(sA.peers.map((p) => p.id)), new Set([B.id, C.id]), 'spy should see both discussants');
    assert.strictEqual(sB.role, 'discussant');
    assert.strictEqual(sC.role, 'discussant');
    assert.strictEqual(sB.question, 'Pineapple on pizza?');
    assert.strictEqual(sC.question, 'Pineapple on pizza?');
    assert.deepStrictEqual(new Set(sB.peers.map((p) => p.id)), new Set([A.id, C.id]), 'discussant should see the other discussant + silent spy');
    assert.deepStrictEqual(new Set(sC.peers.map((p) => p.id)), new Set([A.id, B.id]), 'discussant should see the other discussant + silent spy');
    let spySpoke = false;
    B.on('message', () => { spySpoke = true; });
    A.emit('message', { recipients: { [B.id]: Buffer.alloc(32, 7).toString('base64') } });
    await sleep(300);
    assert.strictEqual(spySpoke, false, 'the spy must not be able to send messages');
    console.log('✓ spy mode: asker (spy) matched with two discussants; spy cannot speak');

    // 7) admission queue: 3 active slots are full (A, B, C); D waits, E is rejected (queue full)
    const dConn = await verifiedConnectFull();
    const D = dConn.s;
    assert.strictEqual(dConn.admission.status, 'waiting', '4th concurrent user must wait in the queue');
    assert.strictEqual(dConn.admission.position, 1, 'first waiter is at position 1');
    assert.strictEqual(dConn.admission.capacity, 3);
    assert.strictEqual(dConn.admission.active, 3);
    assert.strictEqual(dConn.admission.waiting, 1);

    const eConn = await verifiedConnectFull();
    const E = eConn.s;
    assert.strictEqual(eConn.admission.status, 'full', 'user beyond the waiting-room cap must be rejected');
    for (let i = 0; i < 30 && E.connected; i++) await sleep(100);
    assert.strictEqual(E.connected, false, 'queue-full socket must be disconnected');

    await sleep(1800); // server enforces FIND_MIN_MS after verification
    const waitErrP = once(D, 'error-msg');
    D.emit('find', { username: 'Dana', age: 24, bio: 'queued', gender: 'man', seeking: 'women', interests: ['music'], mode: 'text', section: 'moderated' });
    const waitErr = await waitErrP;
    assert.strictEqual(waitErr.code, 'WAITING', 'waiting user must not be able to search');
    console.log('✓ admission queue: extra user waits at #1, queue-full rejected + disconnected, waiting user cannot search');

    // Active user C leaves -> D is admitted; D can then search and match with A
    const dAdmP = onceWhere(D, 'admission', (p) => p && p.status === 'admitted', 8000);
    C.close();
    const dAdm = await dAdmP;
    assert.strictEqual(dAdm.status, 'admitted');
    const againA = once(A, 'matched');
    const againD = once(D, 'matched');
    A.emit('find', { username: 'Alice', age: 25, bio: 'hi', gender: 'woman', seeking: 'everyone', interests: [], mode: 'text', section: 'moderated' });
    D.emit('find', { username: 'Dana', age: 24, bio: 'queued', gender: 'man', seeking: 'women', interests: [], mode: 'text', section: 'moderated' });
    const [am, dm] = await Promise.all([againA, againD]);
    assert.strictEqual(dm.partner.username, 'Alice');
    assert.strictEqual(am.partner.username, 'Dana');
    console.log('✓ admission queue: leaving frees the slot, next waiter is admitted and can match');

    A.close(); B.close(); D.close();
    console.log('\nALL SMOKE TESTS PASSED');
  } finally {
    stop();
  }
}

main().catch((e) => { console.error('SMOKE TEST FAILED:', e.message); process.exitCode = 1; });
