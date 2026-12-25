/*
 * End-to-end smoke test: PoW handshake, 18+ gate, matchmaking, E2E encryption,
 * report flow. Run: npm test  (requires devDependency socket.io-client).
 */
const { spawn } = require('child_process');
const path = require('path');
const assert = require('assert');
const { webcrypto } = require('crypto');
const { io } = require('socket.io-client');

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

function rawConnect() {
  return new Promise((resolve, reject) => {
    const s = io(URL, { transports: ['websocket'], extraHeaders: { 'user-agent': UA }, reconnection: false });
    s.on('connect', () => resolve(s));
    s.on('connect_error', (e) => reject(new Error('connect_error: ' + e.message)));
  });
}
async function verifiedConnect() {
  const s = await rawConnect();
  const chal = await once(s, 'challenge');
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
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), POW_DIFFICULTY: '12', ALLOWED_ORIGINS: '*' },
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

    A.close(); B.close(); C.close();
    console.log('\nALL SMOKE TESTS PASSED');
  } finally {
    stop();
  }
}

main().catch((e) => { console.error('SMOKE TEST FAILED:', e.message); process.exitCode = 1; });
