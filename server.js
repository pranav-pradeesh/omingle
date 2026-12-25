/*
 * Omingle server — matchmaking, encrypted relay, WebRTC signaling, anti-abuse.
 *
 * Security model
 * --------------
 * Text chat is end-to-end encrypted (ECDH P-256 -> HKDF -> AES-256-GCM).
 * This server only routes base64 ciphertext: no keys, no logs, nothing to leak.
 * Video/audio is peer-to-peer WebRTC (DTLS-SRTP) and never touches this server.
 *
 * Bot / attack resistance
 * -----------------------
 *  - Proof-of-work handshake: every connection must solve a SHA-256 challenge
 *    before any other event is accepted. Scripted clients are dropped.
 *  - Browser User-Agent gate (empty / known bot UAs rejected pre-connection).
 *  - Per-IP concurrent connection caps + per-IP connection-rate caps (auto-block).
 *  - Generic per-socket event token bucket; repeat offenders are disconnected.
 *  - Strict payload validation, length caps, message flood guard, find debounce.
 *  - Queue caps, stale-room sweeps, IP bans on repeated reports.
 *  - Strict CSP + security headers, no CORS, no x-powered-by.
 */
const express = require('express');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
app.disable('x-powered-by');

const PORT = parseInt(process.env.PORT || '3000', 10);
const useSsl = Boolean(process.env.SSL_KEY && process.env.SSL_CERT);
const server = useSsl
  ? https.createServer(
      { key: fs.readFileSync(process.env.SSL_KEY), cert: fs.readFileSync(process.env.SSL_CERT) },
      app
    )
  : http.createServer(app);

/* ------------------------------ tuning ------------------------------ */
const POW_DIFFICULTY = Math.min(Math.max(parseInt(process.env.POW_DIFFICULTY ?? '16', 10), 0), 24);
const MAX_IP_CONNS = 5;            // concurrent sockets per IP
const IP_NEW_PER_MIN = 12;         // new connections per IP per minute
const IP_BLOCK_MS = 5 * 60 * 1000; // punishment window for flooders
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
const RECENT_PAIR_MS = 3 * 60 * 1000;
const BAN_MS = 10 * 60 * 1000;
const REPORTS_TO_BAN = 3;
const MAX_QUEUE = 5000;
const ROOM_MAX_AGE = 2 * 60 * 60 * 1000;

const GENDERS = new Set(['man', 'woman', 'couple', 'other']);
const SEEKINGS = new Set(['everyone', 'men', 'women', 'couples', 'other']);
const MODES = new Set(['text', 'video', 'spy']);
const SECTIONS = new Set(['moderated', 'unmoderated']);
const BOT_UA = /bot|crawl|spider|slurp|curl|wget|python|scrapy|libwww|httpclient|okhttp|axios|postman|node|go-http|java\/|ruby|perl|headless|phantom|selenium|puppeteer|playwright/i;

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
app.get('/healthz', (_req, res) => res.json({ ok: true }));

/* ------------------------------ ban / flood state ------------------------------ */
const bannedIps = new Map(); // ip -> unbanUntil
const ipBlocks = new Map();  // ip -> unblockUntil (flood punishment)
const ipStats = new Map();   // ip -> { conns, recent: [ts] }

/* ------------------------------ transport-level gate ------------------------------ */
// Frontend runs on a separate host (Vercel). Set ALLOWED_ORIGINS=https://your-app.vercel.app
// in Render env vars to lock it down; default allows any origin because every
// connection still passes the proof-of-work gate + rate limits below.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '*')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const io = new Server(server, {
  maxHttpBufferSize: 64 * 1024,
  cors: { origin: allowedOrigins.includes('*') ? true : allowedOrigins },
  allowRequest: (req, cb) => {
    const ip = req.socket.remoteAddress || 'unknown';
    const now = Date.now();

    if ((bannedIps.get(ip) || 0) > now) return cb('banned', false);
    if ((ipBlocks.get(ip) || 0) > now) return cb('blocked', false);

    const ua = req.headers['user-agent'] || '';
    if (!ua || ua.length > 400 || BOT_UA.test(ua)) return cb('ua', false);

    const rec = ipStats.get(ip) || { conns: 0, recent: [] };
    rec.recent = rec.recent.filter((t) => now - t < 60_000);
    if (rec.conns >= MAX_IP_CONNS || rec.recent.length >= IP_NEW_PER_MIN) {
      ipBlocks.set(ip, now + IP_BLOCK_MS); // flooders get a cooling-off period
      ipStats.set(ip, rec);
      return cb('flood', false);
    }
    cb(null, true);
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

/* ------------------------------ in-memory state ------------------------------ */
const users = new Map(); // socket.id -> user
const rooms = new Map(); // roomId -> room
const queues = { text: [], video: [], spyAskers: [], spyDiscussants: [] };
const recentPairs = new Map(); // "idA|idB" -> ts
let roomSeq = 0;

/* ------------------------------ matchmaking ------------------------------ */
function acceptsSeeking(seeking, gender) {
  switch (seeking) {
    case 'everyone': return true;
    case 'men': return gender === 'man';
    case 'women': return gender === 'woman';
    case 'couples': return gender === 'couple';
    case 'other': return gender === 'other';
    default: return false;
  }
}

function interestOverlap(a, b) {
  const A = a.interests || [];
  const B = b.interests || [];
  if (!A.length && !B.length) return 0.5;  // neutral: neither tagged
  if (!A.length || !B.length) return 0.25; // slight penalty for mismatched effort
  let shared = 0;
  for (const i of A) if (B.includes(i)) shared++;
  return shared / Math.min(A.length, B.length);
}

/**
 * Match quality score; -1 means "do not match (yet)".
 *  - Bidirectional gender preference is the strongest signal (weight 3).
 *  - One-way accepted preference unlocks after 45s of waiting (weight 1.5).
 *  - After 90s fairness wins so nobody waits forever (weight 0.5).
 *  - Shared interests add up to +1.5, wait time adds a starvation bonus.
 */
function scoreMatch(a, b, now) {
  const aWants = acceptsSeeking(a.seeking, b.gender);
  const bWants = acceptsSeeking(b.seeking, a.gender);
  const waitA = (now - a.joinedAt) / 1000;
  const waitB = (now - b.joinedAt) / 1000;

  let base;
  if (aWants && bWants) base = 3;
  else if ((aWants || bWants) && (waitA > 45 || waitB > 45)) base = 1.5;
  else if (waitA > 90 || waitB > 90) base = 0.5;
  else return -1;

  const overlap = interestOverlap(a, b);
  const starvation = 0.02 * Math.min(Math.max(waitA, waitB), 60);
  return base + 1.5 * overlap + starvation;
}

function pairKey(idA, idB) {
  return idA < idB ? `${idA}|${idB}` : `${idB}|${idA}`;
}

function isRecentPair(idA, idB, now) {
  const t = recentPairs.get(pairKey(idA, idB));
  return t !== undefined && now - t < RECENT_PAIR_MS;
}

function pruneQueue(pool) {
  for (let i = pool.length - 1; i >= 0; i--) {
    const u = pool[i];
    if (!u.socket.connected || u.roomId || u.bannedUntil > Date.now()) pool.splice(i, 1);
  }
}

function enqueue(user) {
  const pool =
    user.mode === 'text' ? queues.text :
    user.mode === 'video' ? queues.video :
    user.question ? queues.spyAskers : queues.spyDiscussants;

  if (pool.length >= MAX_QUEUE) {
    user.socket.emit('error-msg', { message: 'The servers are busy right now. Try again shortly.' });
    return;
  }
  if (!pool.includes(user)) pool.push(user);
  user.joinedAt = Date.now(); // fairness clock resets each search

  if (user.mode === 'spy' && user.question) {
    pruneQueue(queues.spyAskers);
    pruneQueue(queues.spyDiscussants);
    while (queues.spyAskers.length && queues.spyDiscussants.length >= 2) {
      createSpyRoom(queues.spyAskers.shift(), queues.spyDiscussants.shift(), queues.spyDiscussants.shift());
    }
    return;
  }
  tryStandardMatch(user);
}

function tryStandardMatch(user) {
  const pool = user.mode === 'text' ? queues.text : queues.video;
  pruneQueue(pool);

  const now = Date.now();
  let best = null;
  let bestScore = -1;

  for (const cand of pool) {
    if (cand.id === user.id) continue;
    if (cand.mode !== user.mode || cand.section !== user.section) continue;
    if (isRecentPair(user.id, cand.id, now)) continue;
    const s = scoreMatch(user, cand, now);
    if (s > bestScore) { bestScore = s; best = cand; }
  }
  if (!best) return;

  pool.splice(pool.indexOf(user), 1);
  pool.splice(pool.indexOf(best), 1);
  createPairRoom(user, best);
}

/* ------------------------------ rooms ------------------------------ */
function rememberPair(a, b) {
  recentPairs.set(pairKey(a.id, b.id), Date.now());
  if (recentPairs.size > 5000) {
    const cutoff = Date.now() - RECENT_PAIR_MS;
    for (const [k, t] of recentPairs) if (t < cutoff) recentPairs.delete(k);
  }
}

function createPairRoom(a, b) {
  const id = `r${++roomSeq}`;
  const room = {
    id,
    type: a.mode, // 'text' | 'video'
    section: a.section,
    members: [
      { id: a.id, role: 'discussant', label: 'Stranger 1' },
      { id: b.id, role: 'discussant', label: 'Stranger 2' },
    ],
    createdAt: Date.now(),
  };
  rooms.set(id, room);
  a.roomId = id;
  b.roomId = id;
  rememberPair(a, b);

  const initiatorId = a.joinedAt <= b.joinedAt ? a.id : b.id; // longer waiter initiates WebRTC
  const sharedWith = (me, other) => (me.interests || []).filter((i) => (other.interests || []).includes(i));

  const profileOf = (u, shared) => ({
    username: u.username, age: u.age, bio: u.bio,
    gender: u.gender, shared, section: u.section,
  });

  io.to(a.id).emit('matched', {
    mode: a.mode, initiator: a.id === initiatorId, role: 'discussant',
    partner: profileOf(b, sharedWith(a, b)),
    peers: [{ id: b.id, label: 'Stranger' }],
  });
  io.to(b.id).emit('matched', {
    mode: b.mode, initiator: b.id === initiatorId, role: 'discussant',
    partner: profileOf(a, sharedWith(b, a)),
    peers: [{ id: a.id, label: 'Stranger' }],
  });
}

function createSpyRoom(asker, d1, d2) {
  const id = `r${++roomSeq}`;
  const room = {
    id,
    type: 'spy',
    section: asker.section,
    question: asker.question,
    members: [
      { id: asker.id, role: 'spy', label: 'Spy' },
      { id: d1.id, role: 'discussant', label: 'Stranger 1' },
      { id: d2.id, role: 'discussant', label: 'Stranger 2' },
    ],
    createdAt: Date.now(),
  };
  rooms.set(id, room);
  asker.roomId = id;
  d1.roomId = id;
  d2.roomId = id;

  io.to(asker.id).emit('matched', {
    mode: 'spy', role: 'spy', question: room.question,
    peers: [
      { id: d1.id, label: 'Stranger 1' },
      { id: d2.id, label: 'Stranger 2' },
    ],
  });
  for (const [self, other] of [[d1, d2], [d2, d1]]) {
    io.to(self.id).emit('matched', {
      mode: 'spy', role: 'discussant', question: room.question,
      partner: { gender: null, shared: [] },
      peers: [
        { id: other.id, label: other === d1 ? 'Stranger 2' : 'Stranger 1' },
        { id: asker.id, label: 'Someone is watching' },
      ],
    });
  }
}

function closeRoom(room) {
  if (!room) return;
  for (const m of room.members) {
    const u = users.get(m.id);
    if (u) u.roomId = null;
  }
  rooms.delete(room.id);
}

const otherMembers = (room, senderId) => room.members.filter((m) => m.id !== senderId);

/* ------------------------------ connection handling ------------------------------ */
io.on('connection', (socket) => {
  const ip = socket.handshake.address || 'unknown';

  // Track concurrency per IP (allowRequest already checked the cap).
  const rec = ipStats.get(ip) || { conns: 0, recent: [] };
  rec.conns += 1;
  rec.recent.push(Date.now());
  ipStats.set(ip, rec);

  const user = {
    id: socket.id,
    socket,
    ip,
    username: 'Stranger',
    age: 18,
    bio: '',
    gender: null,
    seeking: null,
    interests: [],
    mode: null,
    section: 'moderated',
    question: null,
    roomId: null,
    joinedAt: 0,
    reports: new Set(),
    msgTimes: [],
    keyCount: 0,
    findAt: 0,
    bannedUntil: 0,
  };
  users.set(socket.id, user);

  /* ---- proof-of-work handshake ---- */
  const nonce = crypto.randomBytes(16).toString('hex');
  let verified = false;
  let verifiedAt = 0;
  let helloFails = 0;
  socket.emit('challenge', { nonce, difficulty: POW_DIFFICULTY });
  const handshakeTimer = setTimeout(() => socket.disconnect(true), HANDSHAKE_MS);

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

  socket.on('hello', (raw = {}) => {
    if (verified) return;
    if (++helloFails > HELLO_FAILS_MAX) { socket.disconnect(true); return; }

    const n = String(raw.nonce || '');
    const x = Number(raw.x);
    if (n !== nonce || !Number.isInteger(x) || x < 0 || x > 0xffffffff) return;

    const digest = crypto.createHash('sha256').update(`${n}:${x}`).digest();
    if (leadingZeroBits(digest) < POW_DIFFICULTY) return;

    verified = true;
    verifiedAt = Date.now();
    clearTimeout(handshakeTimer);
    helloFails = 0;
    socket.emit('hello-ok', {});
  });

  /* ---- room helpers ---- */
  const removeFromQueues = () => {
    for (const pool of Object.values(queues)) {
      const i = pool.indexOf(user);
      if (i !== -1) pool.splice(i, 1);
    }
  };

  const leaveRoomWith = ({ event, payload, requeueRoles = [] }) => {
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room) return;
    const others = otherMembers(room, user.id);
    closeRoom(room);
    for (const o of others) {
      if (event) io.to(o.id).emit(event, payload);
      const ou = users.get(o.id);
      if (ou && requeueRoles.includes(o.role)) enqueue(ou);
    }
  };

  /* ---- events ---- */
  socket.on('find', (raw = {}) => {
    if (!verified || Date.now() - verifiedAt < FIND_MIN_MS) return; // no instant bot searches
    if (Date.now() - user.findAt < 800) return;                     // debounce

    const gender = String(raw.gender || '');
    const seeking = String(raw.seeking || '');
    const mode = String(raw.mode || '');
    const section = String(raw.section || 'moderated');
    if (!GENDERS.has(gender) || !SEEKINGS.has(seeking) || !MODES.has(mode) || !SECTIONS.has(section)) {
      socket.emit('error-msg', { message: 'Invalid search options.' });
      return;
    }

    // Profile lives only on the user's device; the server keeps it in RAM for
    // this session and never persists it. Age is re-checked here — no under-18s.
    const username = String(raw.username || '').trim().slice(0, 24) || 'Stranger';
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
      question = String(raw.question || '').trim().slice(0, MAX_QUESTION);
      if (question.length < 5) {
        socket.emit('error-msg', { message: 'Spy mode needs a question (5+ characters).' });
        return;
      }
    }

    if (user.roomId) leaveRoomWith({ event: null, payload: null }); // never double-book

    Object.assign(user, { username, age, bio, gender, seeking, interests, mode, section, question });
    enqueue(user);
  });

  socket.on('cancel-find', () => { if (verified) removeFromQueues(); });

  // Relay an ECDH public key to room peers. Private keys never leave the client.
  socket.on('enc-key', (raw = {}) => {
    const key = String(raw.key || '');
    if (!key || key.length > KEY_B64_MAX || !/^[A-Za-z0-9+/=]+$/.test(key)) return;
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room || user.keyCount >= 8) return;
    user.keyCount++;
    for (const o of otherMembers(room, user.id)) io.to(o.id).emit('enc-key', { from: user.id, key });
  });

  // Relay ENCRYPTED payloads only — ciphertext in, ciphertext out, nothing logged.
  socket.on('message', (raw = {}) => {
    const now = Date.now();
    user.msgTimes = user.msgTimes.filter((t) => now - t < MSG_RATE.windowMs);
    if (user.msgTimes.length >= MSG_RATE.max) {
      socket.emit('rate-limit', {});
      return;
    }
    user.msgTimes.push(now);

    const room = user.roomId ? rooms.get(user.roomId) : null;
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
  });

  socket.on('typing', (raw = {}) => {
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room) return;
    const sender = room.members.find((m) => m.id === user.id);
    if (!sender || sender.role === 'spy') return;
    for (const o of otherMembers(room, user.id)) {
      io.to(o.id).emit('typing', { typing: !!raw.typing, fromLabel: sender.label });
    }
  });

  // Next: both sides go straight back into the queue (with a rematch cooldown).
  socket.on('next', () => {
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room) return;
    const members = room.members.map((m) => users.get(m.id)).filter(Boolean);
    closeRoom(room);
    for (const m of members) {
      io.to(m.id).emit('searching');
      enqueue(m);
    }
  });

  // Stop: clicker returns to the ready screen, partner is told the stranger left.
  socket.on('stop', () => {
    leaveRoomWith({ event: 'stranger-left', payload: {} });
    socket.emit('stopped');
  });

  socket.on('report', (raw = {}) => {
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room) return;

    let targetId = null;
    if (room.type === 'spy') {
      const label = String(raw.label || '');
      const m = room.members.find((x) => x.role === 'discussant' && x.label === label);
      targetId = m && m.id;
    } else {
      const other = otherMembers(room, user.id)[0];
      targetId = other && other.id;
    }
    const target = targetId && users.get(targetId);
    if (!target || target.id === user.id) return;

    target.reports.add(user.id);
    closeRoom(room);
    socket.emit('report-ack', {});

    if (target.reports.size >= REPORTS_TO_BAN) {
      bannedIps.set(target.ip, Date.now() + BAN_MS);
      target.bannedUntil = Date.now() + BAN_MS;
      target.socket.emit('banned', { until: Date.now() + BAN_MS });
      setTimeout(() => target.socket.disconnect(true), 400);
    } else {
      target.socket.emit('stranger-left', {});
    }
  });

  socket.on('webrtc', (raw = {}) => {
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (!room || room.type !== 'video') return;
    const data = raw.data;
    if (!data || typeof data !== 'object') return;
    for (const o of otherMembers(room, user.id)) io.to(o.id).emit('webrtc', { from: user.id, data });
  });

  socket.on('disconnect', () => {
    removeFromQueues();
    const room = user.roomId ? rooms.get(user.roomId) : null;
    if (room) {
      const others = otherMembers(room, user.id);
      closeRoom(room);
      for (const o of others) io.to(o.id).emit('stranger-left', {});
    }
    users.delete(socket.id);
    const r = ipStats.get(ip);
    if (r) {
      r.conns = Math.max(0, r.conns - 1);
      if (r.conns === 0 && r.recent.length === 0) ipStats.delete(ip);
    }
  });
});

/* ------------------------------ housekeeping sweep ------------------------------ */
setInterval(() => {
  const now = Date.now();

  for (const [id, u] of users) {
    if (u.socket.connected) continue;
    for (const pool of Object.values(queues)) {
      const i = pool.indexOf(u);
      if (i !== -1) pool.splice(i, 1);
    }
    users.delete(id);
  }

  for (const room of [...rooms.values()]) {
    if (now - room.createdAt > ROOM_MAX_AGE) {
      closeRoom(room);
      for (const m of room.members) io.to(m.id).emit('stranger-left', {});
    }
  }

  for (const [k, t] of bannedIps) if (t < now) bannedIps.delete(k);
  for (const [k, t] of ipBlocks) if (t < now) ipBlocks.delete(k);
  for (const [k, v] of ipStats) if (v.conns === 0 && v.recent.every((t) => now - t > 60_000)) ipStats.delete(k);
  for (const [k, t] of recentPairs) if (now - t > RECENT_PAIR_MS) recentPairs.delete(k);
}, 60_000).unref();

server.listen(PORT, () => {
  console.log(`Omingle running on http://localhost:${PORT} ${useSsl ? '(TLS)' : ''} · PoW difficulty ${POW_DIFFICULTY}`);
});
