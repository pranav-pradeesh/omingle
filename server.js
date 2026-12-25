/*
 * Omingle server — matchmaking, encrypted relay, WebRTC signaling, anti-abuse.
 *
 * Security model
 * --------------
 * Text chat is end-to-end encrypted (ECDH P-256 -> HKDF -> AES-256-GCM).
 * This server only routes base64 ciphertext: no keys, no logs, nothing to leak.
 * Video/audio is peer-to-peer WebRTC (DTLS-SRTP) and never touches this server.
 *
 * Horizontal scaling
 * ------------------
 * Set REDIS_URL and run any number of identical instances behind a
 * WebSocket-capable load balancer. Because clients use WebSocket-only
 * transport, no sticky sessions are required. Socket.IO's Redis adapter
 * relays events between nodes; users, rooms, matchmaking queues, IP limits,
 * reports and username reservations live in Redis via atomic Lua scripts.
 * Without REDIS_URL the server runs in a single-process in-memory mode.
 *
 * Bot / attack resistance
 * -----------------------
 *  - Proof-of-work handshake: every connection must solve a SHA-256 challenge
 *    before any other event is accepted. Scripted clients are dropped.
 *  - Browser User-Agent gate (empty / known bot UAs rejected pre-connection).
 *  - Per-IP concurrent connection caps + per-IP connection-rate caps (auto-block),
 *    tracked atomically in the shared store so they hold across every node.
 *  - Generic per-socket event token bucket; repeat offenders are disconnected.
 *  - Strict payload validation, length caps, message flood guard, find debounce.
 *  - Queue caps, stale-room sweeps, IP bans on repeated reports.
 *  - Unique active usernames: reserved atomically, case-insensitive.
 *  - Strict CSP + security headers, locked CORS, no x-powered-by.
 */
'use strict';

const express = require('express');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');
const { createStore, queueNameFor, RECENT_PAIR_MS } = require('./lib/store');
const { scoreMatch } = require('./lib/matching');

const app = express();
app.disable('x-powered-by');

const PORT = parseInt(process.env.PORT || '3000', 10);
const REDIS_URL = String(process.env.REDIS_URL || '').trim();
const REDIS_PREFIX = String(process.env.REDIS_PREFIX || 'omingle:');
const ADAPTER_KEY = String(process.env.REDIS_PREFIX || 'omingle');
const NODE_ID = crypto.randomBytes(4).toString('hex');

const useSsl = Boolean(process.env.SSL_KEY && process.env.SSL_CERT);
const server = useSsl
  ? https.createServer(
      { key: fs.readFileSync(process.env.SSL_KEY), cert: fs.readFileSync(process.env.SSL_CERT) },
      app
    )
  : http.createServer(app);

const store = createStore({ redisUrl: REDIS_URL, prefix: REDIS_PREFIX });
const IS_REDIS = store.mode === 'redis';

/* ------------------------------ tuning ------------------------------ */
const POW_DIFFICULTY = Math.min(Math.max(parseInt(process.env.POW_DIFFICULTY ?? '14', 10), 0), 24);
const MAX_IP_CONNS = 5;            // concurrent sockets per IP
const IP_NEW_PER_MIN = 12;         // new connections per IP per minute
const IP_WINDOW_MS = 60_000;
const IP_BLOCK_MS = 5 * 60 * 1000; // punishment window for flooders
const CONN_TTL_MS = 120_000;       // active-connection lease (refreshed every heartbeat)
const HEARTBEAT_MS = 25_000;
const USER_TTL_MS = 120_000;       // user/room-id/username lease (refreshed while connected)
const EVT_MAX_5S = 40;             // generic event budget per socket
const EVT_STRIKES_MAX = 3;
const HANDSHAKE_MS = 30_000;       // PoW must complete within 30s
const HELLO_FAILS_MAX = 5;
const FIND_MIN_MS = 1500;          // human delay after verification before searching
const MAX_MSG_CHARS = 1500;
const MAX_INTERESTS = 8;
const MAX_QUESTION = 300;
const KEY_B64_MAX = 400;
const MSG_RATE = { windowMs: 6000, max: 12 };
const BAN_MS = 10 * 60 * 1000;
const REPORTS_TO_BAN = 3;
const MAX_QUEUE = Math.max(1, parseInt(process.env.MAX_QUEUE || (IS_REDIS ? '1000000' : '5000'), 10));
const MATCH_SAMPLE = Math.min(Math.max(parseInt(process.env.MATCH_SAMPLE || '48', 10), 4), 256);
// Admission queue: at most MAX_ACTIVE_USERS sockets are admitted at once; everyone else
// waits in FIFO order (up to MAX_WAITING_USERS) and is admitted as soon as an active user leaves.
function envInt(name, def, min, max) {
  const n = parseInt(process.env[name] ?? '', 10);
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(n, min), max);
}
const MAX_ACTIVE_USERS = envInt('MAX_ACTIVE_USERS', 100, 1, 1_000_000);
const MAX_WAITING_USERS = envInt('MAX_WAITING_USERS', 1000, 0, 1_000_000);
const ADMIT_TTL_MS = USER_TTL_MS;  // active-slot lease, refreshed by the heartbeat
const QUEUE_PUSH_MS = 2500;        // waiting-position push interval
const STATS_PUSH_MS = 4000;        // live online-count push interval (only while this node has verified clients)
const ROOM_MAX_AGE = 2 * 60 * 60 * 1000;
const USERNAME_MAX = 24;
const USERNAME_TAKEN_SAMPLE = 12;

const GENDERS = new Set(['man', 'woman', 'couple', 'other']);
const SEEKINGS = new Set(['everyone', 'men', 'women', 'couples', 'other']);
const MODES = new Set(['text', 'video', 'spy']);
const SECTIONS = new Set(['moderated', 'unmoderated']);
const BOT_UA = /bot|crawl|spider|slurp|curl|wget|python|scrapy|libwww|httpclient|okhttp|axios|postman|node|go-http|java\/|ruby|perl|headless|phantom|selenium|puppeteer|playwright/i;
const USERNAME_RE = /^[\p{L}\p{M}\p{N}][\p{L}\p{M}\p{N} ._-]*$/u;

/* ------------------------------ security headers ------------------------------ */
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Permissions-Policy',
    'camera=(self), microphone=(self), geolocation=(), payment=(), usb=(), display-capture=()'
  );
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' https://fonts.googleapis.com",
      "font-src https://fonts.gstatic.com",
      "img-src 'self' data:",
      "media-src 'self' blob: mediastream:",
      "connect-src 'self' ws: wss:",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  next();
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('/healthz', async (_req, res) => {
  let ok = true;
  try { ok = await store.ping(); } catch { ok = false; }
  res.status(ok ? 200 : 503).json({ ok, realtime: store.mode });
});

/* ------------------------------ transport-level gate ------------------------------ */
// The frontend is served by this same server on Render, so set
// ALLOWED_ORIGINS=https://your-service.onrender.com in production; every connection
// still passes PoW + limits.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '*')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const io = new Server(server, {
  // WebSocket-only: no HTTP long-polling, so any node can serve any socket
  // without sticky sessions.
  transports: ['websocket'],
  maxHttpBufferSize: 64 * 1024,
  cors: { origin: allowedOrigins.includes('*') ? true : allowedOrigins },
  allowRequest: (req, cb) => {
    const ip = req.socket.remoteAddress || 'unknown';
    const ua = req.headers['user-agent'] || '';
    if (!ua || ua.length > 400 || BOT_UA.test(ua)) return cb('ua', false);
    const token = crypto.randomBytes(12).toString('hex');
    store
      .admitConnection(ip, token, {
        maxConns: MAX_IP_CONNS,
        newPerMin: IP_NEW_PER_MIN,
        windowMs: IP_WINDOW_MS,
        blockMs: IP_BLOCK_MS,
        activeTtlMs: CONN_TTL_MS,
      })
      .then((res) => {
        if (!res.allowed) return cb(res.reason || 'blocked', false);
        req._omConn = { ip, token };
        cb(null, true);
      })
      .catch((err) => {
        console.error('[admit]', err && err.message ? err.message : err);
        cb('unavailable', false);
      });
  },
});

/* ------------------------------ proof of work ------------------------------ */
function leadingZeroBits(buf) {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) { bits += 8; continue; }
    let n = 0;
    for (let m = 0x80; m && !(byte & m); m >>= 1) n++;
    return bits + n;
  }
  return bits;
}

/* ------------------------------ usernames ------------------------------ */
function cleanUsername(raw) {
  return String(raw ?? '')
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, USERNAME_MAX);
}
function normalizeUsername(name) {
  return name.toLowerCase();
}

async function suggestionsFor(uid, display) {
  const stem = display.replace(/[ ._-]+$/g, '').slice(0, USERNAME_MAX - 4) || 'User';
  const candidates = [];
  for (let i = 2; i <= 13 && candidates.length < 6; i++) candidates.push(`${stem}_${i}`);
  const free = await store.usernamesFree(candidates.map(normalizeUsername), uid);
  return candidates.filter((_, i) => free[i]).slice(0, 3);
}

/**
 * Shared by `username-claim` (live lobby availability) and `find` (final check).
 * When claim=true the username is atomically reserved for this socket; an
 * invalid/empty name releases whatever this socket previously held.
 */
async function usernameResponse(uid, rawName, { claim = true } = {}) {
  const display = cleanUsername(rawName);
  if (!display || !USERNAME_RE.test(display)) {
    if (claim) await store.releaseUsername(uid);
    const taken = await store.takenUsernames('', USERNAME_TAKEN_SAMPLE, uid);
    return {
      username: display,
      available: false,
      claimed: false,
      reason: display ? 'invalid' : 'empty',
      taken: taken.map((t) => t.name),
      suggestions: [],
    };
  }
  const norm = normalizeUsername(display);
  let ok;
  if (claim) {
    const res = await store.claimUsername(uid, display, norm, USER_TTL_MS);
    ok = res.ok;
  } else {
    const free = await store.usernamesFree([norm], uid);
    ok = !!free[0];
  }
  const taken = await store.takenUsernames(norm, USERNAME_TAKEN_SAMPLE, uid);
  const suggestions = ok ? [] : await suggestionsFor(uid, display);
  return {
    username: display,
    available: ok,
    claimed: claim && ok,
    reason: ok ? null : 'taken',
    taken: taken.map((t) => t.name),
    suggestions,
  };
}

/* ------------------------------ local client tracking ------------------------------ */
const localClients = new Map(); // socket.id -> { socket, ip, token, verified, admission }
let roomSeq = 0;
function newRoomId() {
  return `r${NODE_ID}-${++roomSeq}-${crypto.randomBytes(3).toString('hex')}`;
}

function publicUser(u) {
  return {
    id: u.id, ip: u.ip, username: u.username, age: u.age, bio: u.bio,
    gender: u.gender, seeking: u.seeking, interests: u.interests,
    mode: u.mode, section: u.section, question: u.question,
  };
}

const otherMembers = (room, senderId) => (room.members || []).filter((m) => m.id !== senderId);

/* ------------------------------ admission queue (waiting room) ------------------------------ */
function admissionCfg() {
  return { maxActive: MAX_ACTIVE_USERS, maxWaiting: MAX_WAITING_USERS, ttlMs: ADMIT_TTL_MS };
}
function admissionPayload(adm) {
  const base = { active: adm.active, waiting: adm.waiting, capacity: MAX_ACTIVE_USERS };
  if (adm.status === 'waiting') return { status: 'waiting', position: adm.position, ...base };
  return { status: adm.status, ...base };
}
// A slot was freed (or a node crashed and its lease expired): tell the promoted socket(s).
// io.to(id) reaches the socket even when another node owns it (Socket.IO id room + Redis adapter).
function emitAdmitted(ids) {
  if (!ids || !ids.length) return;
  for (const id of ids) {
    const c = localClients.get(id);
    if (c) c.admission = 'admitted';
    io.to(id).emit('admission', { status: 'admitted', capacity: MAX_ACTIVE_USERS });
  }
}

/* Live public counters: admitted connected users + their gender breakdown.
   Each local client also gets `you.gender` (the gender currently stored for it,
   or null before its first search), so the client can exclude itself when
   checking whether anyone of its chosen gender is online. */
function onlineStatsPayload(base, entry) {
  return {
    online: base.online,
    byGender: { ...base.byGender },
    you: { gender: (entry && entry.user && entry.user.gender) || null },
  };
}
async function pushOnlineStats(targetIds = null) {
  const base = await store.onlineStats(Date.now());
  if (targetIds) {
    for (const id of targetIds) {
      const c = localClients.get(id);
      if (c && c.socket && c.socket.connected) c.socket.emit('online-stats', onlineStatsPayload(base, c));
    }
    return;
  }
  for (const c of localClients.values()) {
    if (c.verified && c.socket && c.socket.connected) c.socket.emit('online-stats', onlineStatsPayload(base, c));
  }
}

function sharedWith(me, other) {
  return (me.interests || []).filter((i) => (other.interests || []).includes(i));
}

function profileOf(u, shared) {
  return { username: u.username, age: u.age, bio: u.bio, gender: u.gender, shared, section: u.section };
}

function emitPairMatched(self, cand, queueName) {
  const room = {
    id: newRoomId(),
    type: self.mode,
    section: self.section,
    members: [
      { id: self.id, role: 'discussant', label: 'Stranger 1' },
      { id: cand.id, role: 'discussant', label: 'Stranger 2' },
    ],
    createdAt: Date.now(),
  };
  return store
    .claimPair({
      aId: self.id, bId: cand.id, queueName, room,
      urTtlMs: USER_TTL_MS, roomTtlMs: ROOM_MAX_AGE,
    })
    .then(async (ok) => {
      if (!ok) return false;
      try { await store.rememberPair(self.id, cand.id, RECENT_PAIR_MS); } catch {}
      const initiatorId = (self.joinedAt || 0) <= (cand.joinedAt || 0) ? self.id : cand.id;
      io.to(self.id).emit('matched', {
        mode: self.mode, initiator: self.id === initiatorId, role: 'discussant',
        partner: profileOf(cand.user, sharedWith(self, cand.user)),
        peers: [{ id: cand.id, label: 'Stranger' }],
      });
      io.to(cand.id).emit('matched', {
        mode: self.mode, initiator: cand.id === initiatorId, role: 'discussant',
        partner: profileOf(self, sharedWith(cand.user, self)),
        peers: [{ id: self.id, label: 'Stranger' }],
      });
      return true;
    });
}

async function tryStandardMatch(self, queueName) {
  for (let attempt = 0; attempt < 4; attempt++) {
    if (!self || !self.id) return;
    if (await store.getRoomId(self.id)) return; // already matched by another node
    const cands = await store.sampleQueue(queueName, MATCH_SAMPLE, self.id, RECENT_PAIR_MS);
    if (!cands.length) return;
    const now = Date.now();
    const scored = [];
    for (const c of cands) {
      const score = scoreMatch(self, { ...c.user, joinedAt: c.joinedAt }, now);
      if (score >= 0) scored.push({ ...c, score });
    }
    if (!scored.length) return;
    scored.sort((a, b) => b.score - a.score || a.joinedAt - b.joinedAt);
    for (const cand of scored.slice(0, 4)) {
      const ok = await emitPairMatched(self, cand, queueName);
      if (ok) return;
    }
    // All sampled candidates were claimed/stopped concurrently: sample again.
  }
}

function emitSpyMatched(asker, d1, d2, room) {
  const question = room.question;
  io.to(asker.id).emit('matched', {
    mode: 'spy', role: 'spy', question,
    peers: [
      { id: d1.id, label: 'Stranger 1' },
      { id: d2.id, label: 'Stranger 2' },
    ],
  });
  io.to(d1.id).emit('matched', {
    mode: 'spy', role: 'discussant', question, partner: { gender: null, shared: [] },
    peers: [
      { id: d2.id, label: 'Stranger 2' },
      { id: asker.id, label: 'Someone is watching' },
    ],
  });
  io.to(d2.id).emit('matched', {
    mode: 'spy', role: 'discussant', question, partner: { gender: null, shared: [] },
    peers: [
      { id: d1.id, label: 'Stranger 1' },
      { id: asker.id, label: 'Someone is watching' },
    ],
  });
}

async function runSpyMatch(section, _triggerId) {
  const sec = section === 'unmoderated' ? 'unmoderated' : 'moderated';
  const askerQueue = `spyA:${sec}`;
  const discussQueue = `spyD:${sec}`;
  for (let attempt = 0; attempt < 4; attempt++) {
    const [askers, ds] = await Promise.all([
      store.sampleQueue(askerQueue, MATCH_SAMPLE, null, RECENT_PAIR_MS),
      store.sampleQueue(discussQueue, MATCH_SAMPLE, null, RECENT_PAIR_MS),
    ]);
    if (!askers.length || ds.length < 2) return;
    askers.sort((a, b) => a.joinedAt - b.joinedAt); // FIFO fairness: oldest asker first
    ds.sort((a, b) => a.joinedAt - b.joinedAt);     // oldest two discussants
    const d1 = ds[0];
    const d2 = ds[1];
    let anyClaim = false;
    for (const asker of askers.slice(0, 4)) {
      if (!asker.user.question) continue;
      const room = {
        id: newRoomId(),
        type: 'spy',
        section: sec,
        question: asker.user.question,
        members: [
          { id: asker.id, role: 'spy', label: 'Spy' },
          { id: d1.id, role: 'discussant', label: 'Stranger 1' },
          { id: d2.id, role: 'discussant', label: 'Stranger 2' },
        ],
        createdAt: Date.now(),
      };
      const ok = await store.claimSpy({
        askerId: asker.id, d1Id: d1.id, d2Id: d2.id,
        askerQueue, discussQueue, room,
        urTtlMs: USER_TTL_MS, roomTtlMs: ROOM_MAX_AGE,
      });
      if (ok) {
        emitSpyMatched(asker, d1, d2, room);
        return;
      }
      anyClaim = true;
    }
    if (!anyClaim) return;
    // A candidate was taken concurrently: re-sample and retry.
  }
}

async function triggerMatch(userLike) {
  if (!userLike || !userLike.id) return;
  try {
    if (userLike.mode === 'spy') await runSpyMatch(userLike.section, userLike.id);
    else await tryStandardMatch(userLike, queueNameFor(userLike));
  } catch (e) {
    console.error('[match]', e && e.message ? e.message : e);
  }
}

/* ------------------------------ connection handling ------------------------------ */
io.on('connection', (socket) => {
  const conn = (socket.request && socket.request._omConn) || null;
  if (!conn) { socket.disconnect(true); return; }
  const { ip, token } = conn;

  const user = {
    id: socket.id,
    ip,
    username: '',
    age: 18,
    bio: '',
    gender: null,
    seeking: null,
    interests: [],
    mode: null,
    section: 'moderated',
    question: null,
    joinedAt: 0,
    msgTimes: [],
    findAt: 0,
  };
  const localEntry = { socket, ip, token, verified: false, admission: 'pending', user };
  localClients.set(socket.id, localEntry);

  /* ---- proof-of-work handshake ---- */
  const nonce = crypto.randomBytes(16).toString('hex');
  let verified = false;
  let verifiedAt = 0;
  let helloFails = 0;
  let handshakeTimer = null;

  /* ---- serialize state-changing events for this socket ---- */
  let chain = Promise.resolve();
  const serial = (fn) => (...args) => {
    chain = chain
      .then(() => fn(...args))
      .catch((err) => console.error('[handler]', err && err.message ? err.message : err));
  };

  socket.emit('challenge', { nonce, difficulty: POW_DIFFICULTY });
  handshakeTimer = setTimeout(() => socket.disconnect(true), HANDSHAKE_MS);

  /* ---- generic event throttle + verification gate ---- */
  let evts = [];
  let evtStrikes = 0;
  socket.use((packet, next) => {
    const [evt] = packet;
    if (evt === 'hello') return next();
    if (!verified) return; // bots that skip the handshake are silently dropped
    const now = Date.now();
    evts = evts.filter((t) => now - t < 5_000);
    if (evts.length >= EVT_MAX_5S) {
      if (++evtStrikes >= EVT_STRIKES_MAX) socket.disconnect(true);
      return;
    }
    evts.push(now);
    next();
  });

  socket.on('hello', serial(async (raw = {}) => {
    if (verified) return;
    if (++helloFails > HELLO_FAILS_MAX) { socket.disconnect(true); return; }

    const n = String(raw.nonce || '');
    const x = Number(raw.x);
    if (n !== nonce || !Number.isInteger(x) || x < 0 || x > 0xffffffff) return;

    const digest = crypto.createHash('sha256').update(`${n}:${x}`).digest();
    if (leadingZeroBits(digest) < POW_DIFFICULTY) return;

    verified = true;
    verifiedAt = Date.now();
    localEntry.verified = true;
    clearTimeout(handshakeTimer);
    helloFails = 0;
    try {
      await store.saveUser(publicUser(user), USER_TTL_MS);
    } catch (e) {
      console.error('[hello:save]', e && e.message ? e.message : e);
      socket.disconnect(true);
      return;
    }
    socket.emit('hello-ok', {});

    // Admission queue: only MAX_ACTIVE_USERS sockets are admitted at once. Extras join a
    // FIFO waiting room and are promoted automatically when an active user disconnects.
    let adm;
    try {
      adm = await store.joinAdmission(user.id, { now: Date.now(), ...admissionCfg() });
    } catch (e) {
      console.error('[hello:admission]', e && e.message ? e.message : e);
      socket.disconnect(true);
      return;
    }
    localEntry.admission = adm.status;
    socket.emit('admission', admissionPayload(adm));
    if (adm.promoted && adm.promoted.length) emitAdmitted(adm.promoted);
    if (adm.status === 'full') {
      // Waiting room is full too: free this connection so it does not sit idle.
      socket.disconnect(true);
      return;
    }
    try { await pushOnlineStats([user.id]); } catch (e) {
      console.error('[hello:stats]', e && e.message ? e.message : e);
    }
  }));

  /* ---- live username availability + reservation (lobby) ---- */
  socket.on('username-claim', serial(async (raw = {}) => {
    if (!verified) return;
    const payload = await usernameResponse(user.id, raw.username, { claim: true });
    socket.emit('username-status', payload);
  }));

  /* ---- events ---- */
  socket.on('find', serial(async (raw = {}) => {
    if (!verified || Date.now() - verifiedAt < FIND_MIN_MS) return; // no instant bot searches
    if (Date.now() - user.findAt < 800) return;                     // debounce

    // Only admitted sockets (holding an active slot) may search.
    let admitted = false;
    try {
      admitted = await store.isAdmitted(user.id, Date.now());
    } catch (e) {
      console.error('[find:admission]', e && e.message ? e.message : e);
      socket.emit('error-msg', { message: 'Service temporarily busy. Try again.' });
      return;
    }
    if (!admitted) {
      socket.emit('error-msg', {
        message: 'You are still in the waiting room — you\'ll be let in automatically when someone leaves.',
        code: 'WAITING',
      });
      return;
    }

    const gender = String(raw.gender || '');
    const seeking = String(raw.seeking || '');
    const mode = String(raw.mode || '');
    const section = String(raw.section || 'moderated');
    if (!GENDERS.has(gender) || !SEEKINGS.has(seeking) || !MODES.has(mode) || !SECTIONS.has(section)) {
      socket.emit('error-msg', { message: 'Invalid search options.' });
      return;
    }

    const username = cleanUsername(raw.username);
    if (!username || !USERNAME_RE.test(username)) {
      socket.emit('error-msg', { message: 'Choose a username (1–24 characters: letters, numbers, spaces, . _ -).' });
      return;
    }

    // Profile lives only on the user's device; the server keeps it transiently in
    // the shared store for this session and never persists it. Age is re-checked
    // here — no under-18s.
    const age = parseInt(raw.age, 10);
    if (!Number.isInteger(age) || age < 18 || age > 120) {
      socket.emit('error-msg', { message: 'You must be 18 or older to use Omingle.' });
      return;
    }
    const bio = String(raw.bio || '').replace(/[<>]/g, '').trim().slice(0, 160);

    let interests = Array.isArray(raw.interests) ? raw.interests : [];
    interests = interests
      .map((i) => String(i).trim().toLowerCase().slice(0, 24))
      .filter(Boolean)
      .slice(0, MAX_INTERESTS);

    let question = null;
    if (mode === 'spy') {
      const q = String(raw.question || '').replace(/[<>]/g, '').trim().slice(0, MAX_QUESTION);
      if (q) {
        if (q.length < 5) {
          socket.emit('error-msg', { message: 'Spy question needs at least 5 characters (or leave it empty to join as a discussant).' });
          return;
        }
        question = q;
      }
    }

    // Reserve the username atomically first: duplicates are impossible across nodes.
    const norm = normalizeUsername(username);
    let claimed;
    try {
      claimed = await store.claimUsername(user.id, username, norm, USER_TTL_MS);
    } catch (e) {
      console.error('[find:username]', e && e.message ? e.message : e);
      socket.emit('error-msg', { message: 'Service temporarily busy. Try again.' });
      return;
    }
    if (!claimed.ok) {
      const status = await usernameResponse(user.id, username, { claim: false });
      socket.emit('username-status', status);
      const sug = status.suggestions.length ? ` Try ${status.suggestions.join(' or ')}.` : '';
      socket.emit('error-msg', { message: `Username "${username}" is already taken.${sug}`, code: 'USERNAME_TAKEN' });
      return;
    }

    user.findAt = Date.now();
    Object.assign(user, { username, age, bio, gender, seeking, interests, mode, section, question });

    // Never double-book: leave any current room / cancel any queued search.
    const left = await store.leaveRoom(user.id);
    if (left.closed && left.room) {
      for (const o of otherMembers(left.room, user.id)) io.to(o.id).emit('stranger-left', {});
    }

    await store.saveUser(publicUser(user), USER_TTL_MS);
    const res = await store.enqueue(user.id, queueNameFor(user), Date.now(), { maxQueue: MAX_QUEUE, ttlMs: USER_TTL_MS });
    if (!res.ok) {
      if (res.reason === 'full') {
        socket.emit('error-msg', { message: 'The servers are busy right now. Try again shortly.' });
      }
      return;
    }
    user.joinedAt = res.joinedAt;
    await triggerMatch(user);
  }));

  socket.on('cancel-find', serial(async () => {
    if (!verified) return;
    await store.cancelSearch(user.id);
  }));

  // Relay an ECDH public key to room peers. Private keys never leave the client.
  socket.on('enc-key', serial(async (raw = {}) => {
    if (!verified) return;
    const key = String(raw.key || '');
    if (!key || key.length > KEY_B64_MAX || !/^[A-Za-z0-9+/=]+$/.test(key)) return;
    const roomId = await store.getRoomId(user.id);
    const room = roomId ? await store.getRoom(roomId) : null;
    if (!room) return;
    for (const o of otherMembers(room, user.id)) io.to(o.id).emit('enc-key', { from: user.id, key });
  }));

  // Relay ENCRYPTED payloads only — ciphertext in, ciphertext out, nothing logged.
  socket.on('message', serial(async (raw = {}) => {
    if (!verified) return;
    const now = Date.now();
    user.msgTimes = user.msgTimes.filter((t) => now - t < MSG_RATE.windowMs);
    if (user.msgTimes.length >= MSG_RATE.max) {
      socket.emit('rate-limit', {});
      return;
    }
    user.msgTimes.push(now);

    const roomId = await store.getRoomId(user.id);
    const room = roomId ? await store.getRoom(roomId) : null;
    if (!room) return;
    const sender = room.members.find((m) => m.id === user.id);
    if (!sender || sender.role === 'spy') return; // the spy watches, never speaks

    const recipients = raw.recipients;
    if (!recipients || typeof recipients !== 'object' || Array.isArray(recipients)) return;
    const allowed = new Set(otherMembers(room, user.id).map((m) => m.id));

    for (const [targetId, data] of Object.entries(recipients).slice(0, 3)) {
      if (!allowed.has(targetId)) continue;
      const payload = String(data);
      if (!payload || payload.length > 8000) continue;
      io.to(targetId).emit('message', { from: user.id, fromLabel: sender.label, data: payload });
    }
  }));

  socket.on('typing', serial(async (raw = {}) => {
    if (!verified) return;
    const roomId = await store.getRoomId(user.id);
    const room = roomId ? await store.getRoom(roomId) : null;
    if (!room) return;
    const sender = room.members.find((m) => m.id === user.id);
    if (!sender || sender.role === 'spy') return;
    for (const o of otherMembers(room, user.id)) {
      io.to(o.id).emit('typing', { typing: !!raw.typing, fromLabel: sender.label });
    }
  }));

  // Next: atomically close the room and put every member straight back in queues.
  socket.on('next', serial(async () => {
    if (!verified) return;
    const roomId = await store.getRoomId(user.id);
    if (!roomId) return;
    const room = await store.getRoom(roomId);
    const now = Date.now();
    if (!room) {
      // Stale room-id (e.g. room expired): clear it and re-queue self.
      await store.leaveRoom(user.id);
      await store.saveUser(publicUser(user), USER_TTL_MS);
      const res = await store.enqueue(user.id, queueNameFor(user), now, { maxQueue: MAX_QUEUE, ttlMs: USER_TTL_MS });
      if (!res.ok) {
        if (res.reason === 'full') socket.emit('error-msg', { message: 'The servers are busy right now. Try again shortly.' });
        return;
      }
      user.joinedAt = res.joinedAt;
      socket.emit('searching');
      await triggerMatch(user);
      return;
    }

    const memberIds = room.members.map((m) => m.id);
    const memberUsers = await store.getUsers(memberIds);
    const targets = [];
    memberUsers.forEach((u, i) => {
      if (u) targets.push({ id: memberIds[i], queueName: queueNameFor(u) });
    });

    const result = await store.nextRoom(user.id, targets, now);
    if (result.status === 'missing') {
      let res;
      try {
        await store.saveUser(publicUser(user), USER_TTL_MS);
        res = await store.enqueue(user.id, queueNameFor(user), now, { maxQueue: MAX_QUEUE, ttlMs: USER_TTL_MS });
      } catch (e) {
        console.error('[next:missing]', e && e.message ? e.message : e);
        return;
      }
      if (!res || !res.ok) {
        if (res && res.reason === 'full') socket.emit('error-msg', { message: 'The servers are busy right now. Try again shortly.' });
        return;
      }
      user.joinedAt = res.joinedAt;
      socket.emit('searching');
      await triggerMatch(user);
      return;
    }
    if (result.status !== 'ok' || !result.room) return;

    for (const m of room.members) io.to(m.id).emit('searching');
    for (let i = 0; i < memberIds.length; i++) {
      const u = memberUsers[i];
      if (!u) continue;
      await triggerMatch({ ...u, id: memberIds[i], joinedAt: now });
    }
  }));

  // Stop: close room, notify others, cancel any queue entry, return to lobby.
  socket.on('stop', serial(async () => {
    if (!verified) return;
    const left = await store.leaveRoom(user.id);
    if (left.closed && left.room) {
      for (const o of otherMembers(left.room, user.id)) io.to(o.id).emit('stranger-left', {});
    }
    socket.emit('stopped');
  }));

  socket.on('report', serial(async (raw = {}) => {
    if (!verified) return;
    const left = await store.leaveRoom(user.id);
    const room = left.room;
    if (!left.closed || !room) return;

    let targetId = null;
    if (room.type === 'spy') {
      const label = String(raw.label || '');
      const m = room.members.find((x) => x.role === 'discussant' && x.label === label);
      targetId = m ? m.id : null;
    } else {
      const other = otherMembers(room, user.id)[0];
      targetId = other ? other.id : null;
    }
    socket.emit('report-ack', {});

    // Other bystanders in a spy room are told the room ended.
    for (const m of room.members) {
      if (m.id !== user.id && m.id !== targetId) io.to(m.id).emit('stranger-left', {});
    }
    if (!targetId || targetId === user.id) return;

    let target = null;
    try { target = await store.getUser(targetId); } catch {}
    if (!target) return;

    let count = 1;
    try { count = await store.addReport(targetId, user.id, BAN_MS); } catch {}
    if (count >= REPORTS_TO_BAN) {
      const until = Date.now() + BAN_MS;
      try { await store.banIp(target.ip, BAN_MS); } catch {}
      io.to(targetId).emit('banned', { until });
      try { io.in(targetId).disconnectSockets(true); } catch (e) {
        console.error('[report:kick]', e && e.message ? e.message : e);
      }
    } else {
      io.to(targetId).emit('stranger-left', {});
    }
  }));

  socket.on('webrtc', serial(async (raw = {}) => {
    if (!verified) return;
    const roomId = await store.getRoomId(user.id);
    const room = roomId ? await store.getRoom(roomId) : null;
    if (!room || room.type !== 'video') return;
    const data = raw.data;
    if (!data || typeof data !== 'object') return;
    for (const o of otherMembers(room, user.id)) io.to(o.id).emit('webrtc', { from: user.id, data });
  }));

  socket.on('disconnect', serial(async () => {
    clearTimeout(handshakeTimer);
    localClients.delete(socket.id);
    try {
      const res = await store.disconnectUser(user.id);
      if (res.room) {
        for (const o of otherMembers(res.room, user.id)) io.to(o.id).emit('stranger-left', {});
      }
    } catch (e) {
      console.error('[disconnect]', e && e.message ? e.message : e);
    }
    if (verified) {
      try {
        // Leaving (closing tab / losing connection / being banned) frees the active slot or
        // waiting place and immediately admits the next person in line.
        const promoted = await store.leaveAdmission(user.id, { now: Date.now(), maxActive: MAX_ACTIVE_USERS, ttlMs: ADMIT_TTL_MS });
        emitAdmitted(promoted);
      } catch (e) {
        console.error('[disconnect:admission]', e && e.message ? e.message : e);
      }
    }
    try { await store.releaseConnection(ip, token); } catch {}
  }));
});

/* ------------------------------ heartbeat + housekeeping ------------------------------ */
let heartbeatBusy = false;
const heartbeatTimer = setInterval(async () => {
  if (heartbeatBusy) return;
  heartbeatBusy = true;
  try {
    const ids = [];
    const conns = [];
    for (const [id, c] of localClients) {
      conns.push({ ip: c.ip, token: c.token });
      if (c.verified) ids.push(id);
    }
    const now = Date.now();
    await Promise.allSettled([
      ids.length ? store.heartbeat(ids, USER_TTL_MS, now) : Promise.resolve(),
      conns.length ? store.touchConnections(conns, CONN_TTL_MS) : Promise.resolve(),
    ]);
    // Safety net for crashed nodes: reclaim expired active-slot leases and admit waiters.
    try {
      const promoted = await store.promoteAdmission({ now: Date.now(), maxActive: MAX_ACTIVE_USERS, ttlMs: ADMIT_TTL_MS });
      emitAdmitted(promoted);
    } catch (e) {
      console.error('[admission:sweep]', e && e.message ? e.message : e);
    }
  } catch (e) {
    console.error('[heartbeat]', e && e.message ? e.message : e);
  } finally {
    heartbeatBusy = false;
  }
}, HEARTBEAT_MS);
heartbeatTimer.unref();

// Push fresh queue positions (and catch any missed promotion) to this node's waiting sockets.
let queuePushBusy = false;
const queuePushTimer = setInterval(async () => {
  if (queuePushBusy) return;
  const waiters = [];
  for (const [id, c] of localClients) if (c.verified && c.admission === 'waiting') waiters.push(id);
  if (!waiters.length) return;
  queuePushBusy = true;
  try {
    const snap = await store.admissionPositions(waiters, Date.now());
    for (let i = 0; i < waiters.length; i++) {
      const id = waiters[i];
      const entry = localClients.get(id);
      if (!entry || entry.admission !== 'waiting') continue;
      const pos = snap.positions[i];
      if (pos === 0) {
        entry.admission = 'admitted';
        io.to(id).emit('admission', { status: 'admitted', active: snap.active, waiting: snap.waiting, capacity: MAX_ACTIVE_USERS });
      } else if (pos > 0) {
        io.to(id).emit('admission', { status: 'waiting', position: pos, active: snap.active, waiting: snap.waiting, capacity: MAX_ACTIVE_USERS });
      } else {
        // Vanished from both sets (e.g. lease expired during a long stall): re-join the queue.
        try {
          const adm = await store.joinAdmission(id, { now: Date.now(), ...admissionCfg() });
          if (!localClients.has(id)) continue;
          entry.admission = adm.status;
          io.to(id).emit('admission', admissionPayload(adm));
          if (adm.promoted && adm.promoted.length) emitAdmitted(adm.promoted);
          if (adm.status === 'full') entry.socket.disconnect(true);
        } catch (e) {
          console.error('[queue:rejoin]', e && e.message ? e.message : e);
        }
      }
    }
  } catch (e) {
    console.error('[queue:push]', e && e.message ? e.message : e);
  } finally {
    queuePushBusy = false;
  }
}, QUEUE_PUSH_MS);
queuePushTimer.unref();

// Push live online counters to this node's verified clients (lobby, waiting, searching, chat).
let statsPushBusy = false;
const statsPushTimer = setInterval(async () => {
  if (statsPushBusy) return;
  let hasVerified = false;
  for (const c of localClients.values()) {
    if (c.verified && c.socket && c.socket.connected) { hasVerified = true; break; }
  }
  if (!hasVerified) return;
  statsPushBusy = true;
  try {
    await pushOnlineStats();
  } catch (e) {
    console.error('[stats:push]', e && e.message ? e.message : e);
  } finally {
    statsPushBusy = false;
  }
}, STATS_PUSH_MS);
statsPushTimer.unref();

let sweepBusy = false;
const sweepTimer = setInterval(async () => {
  if (sweepBusy) return;
  sweepBusy = true;
  try {
    const expired = await store.sweepRooms(ROOM_MAX_AGE);
    for (const room of expired) {
      for (const m of room.members) io.to(m.id).emit('stranger-left', {});
    }
  } catch (e) {
    console.error('[sweep]', e && e.message ? e.message : e);
  } finally {
    sweepBusy = false;
  }
}, 60_000);
sweepTimer.unref();

/* ------------------------------ startup / shutdown ------------------------------ */
let stopping = false;
async function shutdown() {
  if (stopping) return;
  stopping = true;
  clearInterval(heartbeatTimer);
  clearInterval(sweepTimer);
  clearInterval(queuePushTimer);
  clearInterval(statsPushTimer);
  // Release this node's admission slots/places so a restart or redeploy does not leave
  // ghost entries in Redis that would block new users for the lease duration.
  try {
    const ids = [...localClients.keys()];
    if (ids.length) {
      const cleanup = (async () => {
        await store.dropAdmission(ids);
        const promoted = await store.promoteAdmission({
          now: Date.now(), maxActive: MAX_ACTIVE_USERS, ttlMs: ADMIT_TTL_MS,
        });
        emitAdmitted(promoted);
      })().catch((e) => console.error('[shutdown:admission]', e && e.message ? e.message : e));
      await Promise.race([cleanup, new Promise((r) => setTimeout(r, 1500))]);
    }
  } catch (e) {
    console.error('[shutdown]', e && e.message ? e.message : e);
  }
  try { io.close(); } catch {}
  try { server.close(); } catch {}
  try { await store.close(); } catch {}
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

async function main() {
  // Memory mode has nothing to connect; Redis mode opens pub/sub + command clients.
  await store.init();
  if (store.mode === 'redis') {
    const { createAdapter } = require('@socket.io/redis-adapter');
    io.adapter(createAdapter(store.pub, store.sub, { key: ADAPTER_KEY }));
  } else {
    // In-memory mode: make sure no stale REDIS_URL leaked into the adapter path.
    io.adapter(require('socket.io-adapter').Adapter);
  }
  server.listen(PORT, () => {
    console.log(
      `Omingle running on http://localhost:${PORT}${useSsl ? ' (TLS)' : ''} · ` +
      `PoW ${POW_DIFFICULTY} · ${store.mode} mode · ` +
      `queue ${MAX_ACTIVE_USERS} active + ${MAX_WAITING_USERS} waiting` +
      `${IS_REDIS ? ` (${NODE_ID})` : ''}`
    );
  });
}

main().catch((err) => {
  console.error('Omingle failed to start:', err && err.message ? err.message : err);
  process.exit(1);
});
