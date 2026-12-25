/*
 * Omingle shared state store.
 *
 *  - MemoryStore: single-process default (no REDIS_URL). Zero dependencies.
 *  - RedisStore : horizontally scalable mode. All matchmaking queues, users,
 *                 rooms, IP limits, reports and username reservations live in
 *                 Redis so any number of backend nodes can serve any socket.
 *
 * Socket.IO's Redis adapter (wired in server.js) handles cross-node emits;
 * this module handles all shared state and atomic transitions via Lua scripts.
 */
'use strict';

const { createClient } = require('redis');

/* Queue keys: mode + section. Sorted sets scored by enqueue timestamp (ms). */
const QUEUE_NAMES = Object.freeze([
  'text:moderated', 'text:unmoderated',
  'video:moderated', 'video:unmoderated',
  'spyA:moderated', 'spyA:unmoderated',
  'spyD:moderated', 'spyD:unmoderated',
]);
const QUEUE_NAMES_LUA = QUEUE_NAMES.map((n) => `'${n}'`).join(',');

function queueNameFor(user) {
  const sec = user.section === 'unmoderated' ? 'unmoderated' : 'moderated';
  if (user.mode === 'video') return `video:${sec}`;
  if (user.mode === 'spy') return (user.question ? 'spyA:' : 'spyD:') + sec;
  return `text:${sec}`;
}

function pairKey(a, b) {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

const RECENT_PAIR_MS = 3 * 60 * 1000;

/* ══════════════════════════════ Lua scripts (Redis) ══════════════════════════════ */
/* Shared Lua snippet: free expired active-slot leases (ZSET score = lease expiry ms),
   then promote as many valid waiters (FIFO by ZSET score = join sequence) as slots
   allow. Waiters from crashed nodes are dropped once their user record (u:<id>) is gone. */
const ADMISSION_PROMOTE_LUA = `
local function om_promote(P, activeKey, waitKey, now, maxActive, ttlMs)
  redis.call('ZREMRANGEBYSCORE', activeKey, '-inf', now)
  local promoted = {}
  local free = maxActive - redis.call('ZCARD', activeKey)
  while free > 0 do
    local ids = redis.call('ZRANGE', waitKey, 0, free + 15)
    if #ids == 0 then break end
    for _, wid in ipairs(ids) do
      redis.call('ZREM', waitKey, wid)
      if redis.call('EXISTS', P .. 'u:' .. wid) == 1 then
        redis.call('ZADD', activeKey, now + ttlMs, wid)
        promoted[#promoted + 1] = wid
        free = free - 1
        if free <= 0 then break end
      end
    end
  end
  return promoted
end
`;

const LUA = {
  /* KEYS: ban, block, activeZset, recentZset. ARGV: now, token, activeTtl, maxConns, newPerMin, windowMs, blockMs */
  admit: `
    if redis.call('EXISTS', KEYS[1]) == 1 then return 'banned' end
    if redis.call('EXISTS', KEYS[2]) == 1 then return 'blocked' end
    local now = tonumber(ARGV[1])
    local token = ARGV[2]
    local activeTtl = tonumber(ARGV[3])
    local maxConns = tonumber(ARGV[4])
    local newPerMin = tonumber(ARGV[5])
    local windowMs = tonumber(ARGV[6])
    local blockMs = tonumber(ARGV[7])
    redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
    redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', now - windowMs)
    if redis.call('ZCARD', KEYS[3]) >= maxConns or redis.call('ZCARD', KEYS[4]) >= newPerMin then
      redis.call('SET', KEYS[2], '1', 'PX', blockMs)
      return 'flood'
    end
    redis.call('ZADD', KEYS[3], now + activeTtl, token)
    redis.call('ZADD', KEYS[4], now, tostring(now) .. ':' .. token)
    redis.call('PEXPIRE', KEYS[3], activeTtl + 5000)
    redis.call('PEXPIRE', KEYS[4], windowMs + 5000)
    return 'ok'
  `,

  /* KEYS: userKey. ARGV: prefix, id, queueName, now, maxQueue, roomTtlMs */
  enqueue: `
    local P = ARGV[1]
    local uid = ARGV[2]
    local qname = ARGV[3]
    local now = ARGV[4]
    local maxQ = tonumber(ARGV[5])
    local ttl = tonumber(ARGV[6])
    if redis.call('EXISTS', KEYS[1]) == 0 then return 'gone' end
    if redis.call('EXISTS', P .. 'ur:' .. uid) == 1 then return 'in-room' end
    local target = P .. 'q:' .. qname
    local already = redis.call('ZSCORE', target, uid)
    if not already and redis.call('ZCARD', target) >= maxQ then return 'full' end
    local names = { ${QUEUE_NAMES_LUA} }
    for _, n in ipairs(names) do redis.call('ZREM', P .. 'q:' .. n, uid) end
    redis.call('ZADD', target, now, uid)
    redis.call('PEXPIRE', KEYS[1], ttl)
    return 'ok'
  `,

  /* KEYS: urKey. ARGV: prefix, id */
  cancelSearch: `
    local P = ARGV[1]
    local uid = ARGV[2]
    local names = { ${QUEUE_NAMES_LUA} }
    for _, n in ipairs(names) do redis.call('ZREM', P .. 'q:' .. n, uid) end
    return 1
  `,

  /* KEYS: targetQueue, userA, urA, userB, urB, roomKey.
     ARGV: prefix, idA, idB, roomId, roomJson, urTtlMs, roomTtlMs */
  claimPair: `
    if redis.call('EXISTS', KEYS[2]) == 0 or redis.call('EXISTS', KEYS[4]) == 0 then return 0 end
    if redis.call('EXISTS', KEYS[3]) == 1 or redis.call('EXISTS', KEYS[5]) == 1 then return 0 end
    if not redis.call('ZSCORE', KEYS[1], ARGV[2]) then return 0 end
    if not redis.call('ZSCORE', KEYS[1], ARGV[3]) then return 0 end
    redis.call('ZREM', KEYS[1], ARGV[2], ARGV[3])
    redis.call('SET', KEYS[3], ARGV[4], 'PX', ARGV[6])
    redis.call('SET', KEYS[5], ARGV[4], 'PX', ARGV[6])
    redis.call('SET', KEYS[6], ARGV[5], 'PX', ARGV[7])
    return 1
  `,

  /* KEYS: askerQueue, discussQueue, userA, urA, userD1, urD1, userD2, urD2, roomKey.
     ARGV: prefix, askerId, d1Id, d2Id, roomId, roomJson, urTtlMs, roomTtlMs */
  claimSpy: `
    if redis.call('EXISTS', KEYS[3]) == 0 or redis.call('EXISTS', KEYS[5]) == 0 or redis.call('EXISTS', KEYS[7]) == 0 then return 0 end
    if redis.call('EXISTS', KEYS[4]) == 1 or redis.call('EXISTS', KEYS[6]) == 1 or redis.call('EXISTS', KEYS[8]) == 1 then return 0 end
    if not redis.call('ZSCORE', KEYS[1], ARGV[2]) then return 0 end
    if not redis.call('ZSCORE', KEYS[2], ARGV[3]) or not redis.call('ZSCORE', KEYS[2], ARGV[4]) then return 0 end
    redis.call('ZREM', KEYS[1], ARGV[2])
    redis.call('ZREM', KEYS[2], ARGV[3], ARGV[4])
    redis.call('SET', KEYS[4], ARGV[5], 'PX', ARGV[7])
    redis.call('SET', KEYS[6], ARGV[5], 'PX', ARGV[7])
    redis.call('SET', KEYS[8], ARGV[5], 'PX', ARGV[7])
    redis.call('SET', KEYS[9], ARGV[6], 'PX', ARGV[8])
    return 1
  `,

  /* KEYS: urKey. ARGV: prefix, id. Returns {closed(0|1), roomJson} */
  leaveRoom: `
    local P = ARGV[1]
    local uid = ARGV[2]
    local urKey = KEYS[1]
    local names = { ${QUEUE_NAMES_LUA} }
    for _, n in ipairs(names) do redis.call('ZREM', P .. 'q:' .. n, uid) end
    local roomId = redis.call('GET', urKey)
    if not roomId then return { 0, '' } end
    redis.call('DEL', urKey)
    local roomKey = P .. 'r:' .. roomId
    local roomJson = redis.call('GET', roomKey)
    if not roomJson then return { 0, '' } end
    redis.call('DEL', roomKey)
    local ok, room = pcall(cjson.decode, roomJson)
    if ok and room and room.members then
      for _, m in ipairs(room.members) do
        local k = P .. 'ur:' .. m.id
        if redis.call('GET', k) == roomId then redis.call('DEL', k) end
      end
    end
    return { 1, roomJson }
  `,

  /* KEYS: urKey. ARGV: prefix, id, now, then (memberId, queueName) pairs.
     Returns {1, roomJson} ok | {2, ''} stale roomId | {0, ''} not in a room */
  nextRoom: `
    local P = ARGV[1]
    local uid = ARGV[2]
    local now = ARGV[3]
    local urKey = KEYS[1]
    local roomId = redis.call('GET', urKey)
    if not roomId then return { 0, '' } end
    local roomKey = P .. 'r:' .. roomId
    local roomJson = redis.call('GET', roomKey)
    if not roomJson then redis.call('DEL', urKey); return { 2, '' } end
    redis.call('DEL', roomKey)
    local ok, room = pcall(cjson.decode, roomJson)
    if ok and room and room.members then
      for _, m in ipairs(room.members) do
        local k = P .. 'ur:' .. m.id
        if redis.call('GET', k) == roomId then redis.call('DEL', k) end
      end
    end
    local names = { ${QUEUE_NAMES_LUA} }
    for i = 4, #ARGV, 2 do
      local mid = ARGV[i]
      local qname = ARGV[i + 1]
      for _, n in ipairs(names) do redis.call('ZREM', P .. 'q:' .. n, mid) end
      redis.call('ZADD', P .. 'q:' .. qname, now, mid)
    end
    return { 1, roomJson }
  `,

  /* KEYS: urKey. ARGV: prefix, id. Returns {closed(0|1), roomJson} */
  disconnectUser: `
    local P = ARGV[1]
    local uid = ARGV[2]
    local urKey = KEYS[1]
    local names = { ${QUEUE_NAMES_LUA} }
    for _, n in ipairs(names) do redis.call('ZREM', P .. 'q:' .. n, uid) end
    redis.call('DEL', P .. 'u:' .. uid)
    -- release username reservation held by this socket
    local norm = redis.call('GET', P .. 'unameof:' .. uid)
    if norm then
      local nk = P .. 'uname:' .. norm
      local nc = redis.call('GET', nk)
      if nc then
        local ok, o = pcall(cjson.decode, nc)
        if ok and o and o.id == uid then redis.call('DEL', nk) end
      end
      redis.call('DEL', P .. 'unameof:' .. uid)
      redis.call('ZREM', P .. 'unamelex', norm)
      redis.call('ZREM', P .. 'unamerecent', norm)
    end
    local roomId = redis.call('GET', urKey)
    redis.call('DEL', urKey)
    if not roomId then return { 0, '' } end
    local roomKey = P .. 'r:' .. roomId
    local roomJson = redis.call('GET', roomKey)
    if not roomJson then return { 0, '' } end
    redis.call('DEL', roomKey)
    local ok, room = pcall(cjson.decode, roomJson)
    if ok and room and room.members then
      for _, m in ipairs(room.members) do
        local k = P .. 'ur:' .. m.id
        if redis.call('GET', k) == roomId then redis.call('DEL', k) end
      end
    end
    return { 1, roomJson }
  `,

  /* KEYS: reportSet. ARGV: reporterId, ttlMs */
  addReport: `
    redis.call('SADD', KEYS[1], ARGV[1])
    redis.call('PEXPIRE', KEYS[1], ARGV[2])
    return redis.call('SCARD', KEYS[1])
  `,

  /* KEYS: unameKey, unameOfKey, lexSet, recentSet.
     ARGV: uid, display, norm, now, ttlMs, prefix. Returns 1 claimed / 0 taken */
  claimUsername: `
    local P = ARGV[6]
    local cur = redis.call('GET', KEYS[1])
    if cur then
      local ok, obj = pcall(cjson.decode, cur)
      if ok and obj and obj.id and obj.id ~= ARGV[1] then return 0 end
    end
    local old = redis.call('GET', KEYS[2])
    if old and old ~= ARGV[3] then
      local oldKey = P .. 'uname:' .. old
      local oc = redis.call('GET', oldKey)
      if oc then
        local ok, o = pcall(cjson.decode, oc)
        if ok and o and o.id == ARGV[1] then redis.call('DEL', oldKey) end
      end
      redis.call('ZREM', KEYS[3], old)
      redis.call('ZREM', KEYS[4], old)
    end
    redis.call('SET', KEYS[1], cjson.encode({ id = ARGV[1], name = ARGV[2] }), 'PX', ARGV[5])
    redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[5])
    redis.call('ZADD', KEYS[3], 0, ARGV[3])
    redis.call('ZADD', KEYS[4], ARGV[4], ARGV[3])
    return 1
  `,

  /* KEYS: unameOfKey. ARGV: uid, prefix */
  releaseUsername: `
    local P = ARGV[2]
    local norm = redis.call('GET', KEYS[1])
    if not norm then return 0 end
    local nk = P .. 'uname:' .. norm
    local nc = redis.call('GET', nk)
    if nc then
      local ok, o = pcall(cjson.decode, nc)
      if ok and o and o.id == ARGV[1] then redis.call('DEL', nk) end
    end
    redis.call('DEL', KEYS[1])
    redis.call('ZREM', P .. 'unamelex', norm)
    redis.call('ZREM', P .. 'unamerecent', norm)
    return 1
  `,

  /* KEYS: active-slot ZSET. ARGV: prefix, ttlMs, now, id...
     Refreshes user/room/username TTLs and the admission lease of active sockets. */
  heartbeat: `
    local P = ARGV[1]
    local ttl = tonumber(ARGV[2])
    local now = tonumber(ARGV[3])
    local adm = KEYS[1]
    for i = 4, #ARGV do
      local id = ARGV[i]
      local uk = P .. 'u:' .. id
      if redis.call('EXISTS', uk) == 1 then
        redis.call('PEXPIRE', uk, ttl)
        local urk = P .. 'ur:' .. id
        if redis.call('EXISTS', urk) == 1 then redis.call('PEXPIRE', urk, ttl) end
        local norm = redis.call('GET', P .. 'unameof:' .. id)
        if norm then
          local nk = P .. 'uname:' .. norm
          if redis.call('EXISTS', nk) == 1 then redis.call('PEXPIRE', nk, ttl) end
          redis.call('PEXPIRE', P .. 'unameof:' .. id, ttl)
        end
        if redis.call('ZSCORE', adm, id) then redis.call('ZADD', adm, now + ttl, id) end
      end
    end
    return 1
  `,

  /* Admission queue (active-slot cap + FIFO waiting room).
     KEYS: active ZSET, wait ZSET. ARGV: prefix, id, now, maxActive, maxWaiting, ttlMs.
     Returns { status, activeCount, position(1-based; 0 unless waiting), waitingCount, promotedIds... } */
  joinAdmission: `
    ${ADMISSION_PROMOTE_LUA}
    local P = ARGV[1]
    local id = ARGV[2]
    local now = tonumber(ARGV[3])
    local maxActive = tonumber(ARGV[4])
    local maxWaiting = tonumber(ARGV[5])
    local ttlMs = tonumber(ARGV[6])
    local activeKey = KEYS[1]
    local waitKey = KEYS[2]
    local lease = redis.call('ZSCORE', activeKey, id)
    if lease then
      if tonumber(lease) > now then
        redis.call('ZADD', activeKey, now + ttlMs, id)
        return {'admitted', redis.call('ZCARD', activeKey), 0, redis.call('ZCARD', waitKey)}
      end
      redis.call('ZREM', activeKey, id)
    end
    local wrank = redis.call('ZRANK', waitKey, id)
    if wrank then
      return {'waiting', redis.call('ZCARD', activeKey), wrank + 1, redis.call('ZCARD', waitKey)}
    end
    redis.call('ZREMRANGEBYSCORE', activeKey, '-inf', now)
    local promoted = {}
    if redis.call('ZCARD', activeKey) < maxActive then
      promoted = om_promote(P, activeKey, waitKey, now, maxActive, ttlMs)
    end
    local activeCount = redis.call('ZCARD', activeKey)
    local waitCount = redis.call('ZCARD', waitKey)
    local status
    local position = 0
    if activeCount < maxActive then
      redis.call('ZADD', activeKey, now + ttlMs, id)
      activeCount = activeCount + 1
      status = 'admitted'
    elseif waitCount < maxWaiting then
      local seq = redis.call('INCR', P .. 'adm:seq')
      redis.call('ZADD', waitKey, seq, id)
      waitCount = waitCount + 1
      position = redis.call('ZRANK', waitKey, id) + 1
      status = 'waiting'
    else
      status = 'full'
    end
    local out = {status, activeCount, position, waitCount}
    for _, pid in ipairs(promoted) do out[#out + 1] = pid end
    return out
  `,

  /* KEYS: active, wait. ARGV: prefix, id, now, maxActive, ttlMs -> promoted ids */
  leaveAdmission: `
    ${ADMISSION_PROMOTE_LUA}
    local P = ARGV[1]
    redis.call('ZREM', KEYS[1], ARGV[2])
    redis.call('ZREM', KEYS[2], ARGV[2])
    return om_promote(P, KEYS[1], KEYS[2], tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5]))
  `,

  /* KEYS: active, wait. ARGV: prefix, now, maxActive, ttlMs -> promoted ids */
  promoteAdmission: `
    ${ADMISSION_PROMOTE_LUA}
    local P = ARGV[1]
    local head = redis.call('ZRANGE', KEYS[2], 0, 63)
    for _, wid in ipairs(head) do
      if redis.call('EXISTS', P .. 'u:' .. wid) == 0 then redis.call('ZREM', KEYS[2], wid) end
    end
    return om_promote(P, KEYS[1], KEYS[2], tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]))
  `,

  /* KEYS: active, wait. ARGV: now, id... -> { activeCount, waitingCount, posOr0OrMinus1... } */
  admissionPositions: `
    local now = tonumber(ARGV[1])
    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
    local out = {redis.call('ZCARD', KEYS[1]), redis.call('ZCARD', KEYS[2])}
    for i = 2, #ARGV do
      local id = ARGV[i]
      local lease = redis.call('ZSCORE', KEYS[1], id)
      if lease and tonumber(lease) > now then
        out[#out + 1] = 0
      else
        local rank = redis.call('ZRANK', KEYS[2], id)
        if rank then out[#out + 1] = rank + 1 else out[#out + 1] = -1 end
      end
    end
    return out
  `,

  /* KEYS: active. ARGV: prefix, now -> { online, man, woman, couple, other }
     Counts admitted connected users that still have a live user record. */
  onlineStats: `
    local P = ARGV[1]
    local now = tonumber(ARGV[2])
    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
    local ids = redis.call('ZRANGE', KEYS[1], 0, -1)
    local online, man, woman, couple, other = 0, 0, 0, 0, 0
    for _, id in ipairs(ids) do
      local raw = redis.call('GET', P .. 'u:' .. id)
      if raw then
        local ok, u = pcall(cjson.decode, raw)
        if ok and u then
          online = online + 1
          if u.gender == 'man' then man = man + 1
          elseif u.gender == 'woman' then woman = woman + 1
          elseif u.gender == 'couple' then couple = couple + 1
          elseif u.gender == 'other' then other = other + 1 end
        end
      end
    end
    return {online, man, woman, couple, other}
  `,

  /* KEYS: active, wait. ARGV: id... -> remove without promoting (graceful shutdown) */
  dropAdmission: `
    for i = 1, #ARGV do
      redis.call('ZREM', KEYS[1], ARGV[i])
      redis.call('ZREM', KEYS[2], ARGV[i])
    end
    return #ARGV
  `,
};

/* ══════════════════════════════ MemoryStore ══════════════════════════════ */
class MemoryStore {
  constructor() {
    this.mode = 'memory';
    this.users = new Map();        // id -> user
    this.rooms = new Map();        // roomId -> room
    this.roomIds = new Map();      // id -> roomId
    this.queues = new Map();       // queueName -> Map(id -> joinedAt) (insertion = oldest first)
    for (const q of QUEUE_NAMES) this.queues.set(q, new Map());
    this.recentPairs = new Map();  // pairKey -> ts
    this.bans = new Map();         // ip -> until
    this.blocks = new Map();       // ip -> until
    this.ipStats = new Map();      // ip -> { active: Map(token -> expiry), recent: [ts] }
    this.reports = new Map();      // targetId -> { set: Set, until }
    this.usernames = new Map();    // norm -> { owner, name, expiresAt, reservedAt }
    this.usernameOf = new Map();   // owner(socketId) -> norm
    this.admissionActive = new Map(); // id -> active-slot lease expiry ms
    this.admissionWait = new Map();   // id -> join sequence (Map insertion order = FIFO)
    this.admissionSeq = 0;
  }

  async init() {}
  async close() {}
  async ping() { return true; }

  /* ── connections / anti-abuse ── */
  async admitConnection(ip, token, { maxConns, newPerMin, windowMs = 60_000, blockMs, activeTtlMs }) {
    const now = Date.now();
    if ((this.bans.get(ip) || 0) > now) return { allowed: false, reason: 'banned' };
    if ((this.blocks.get(ip) || 0) > now) return { allowed: false, reason: 'blocked' };
    let rec = this.ipStats.get(ip);
    if (!rec) { rec = { active: new Map(), recent: [] }; this.ipStats.set(ip, rec); }
    for (const [t, exp] of rec.active) if (exp <= now) rec.active.delete(t);
    rec.recent = rec.recent.filter((t) => now - t < windowMs);
    if (rec.active.size >= maxConns || rec.recent.length >= newPerMin) {
      this.blocks.set(ip, now + blockMs);
      return { allowed: false, reason: 'flood' };
    }
    rec.active.set(token, now + activeTtlMs);
    rec.recent.push(now);
    return { allowed: true };
  }

  async touchConnections(list, activeTtlMs) {
    const now = Date.now();
    for (const { ip, token } of list) {
      const rec = this.ipStats.get(ip);
      if (rec && rec.active.has(token)) rec.active.set(token, now + activeTtlMs);
    }
  }

  /* ── admission queue (active-slot cap + FIFO waiting room) ── */
  _waitPosition(id) {
    let pos = 0;
    for (const wid of this.admissionWait.keys()) {
      pos++;
      if (wid === id) return pos;
    }
    return -1;
  }

  _promoteAdmission(now, maxActive, ttlMs) {
    for (const [id, exp] of this.admissionActive) if (exp <= now) this.admissionActive.delete(id);
    const promoted = [];
    while (this.admissionActive.size < maxActive && this.admissionWait.size) {
      const id = this.admissionWait.keys().next().value;
      this.admissionWait.delete(id);
      if (!this.users.has(id)) continue; // stale waiter (user gone)
      this.admissionActive.set(id, now + ttlMs);
      promoted.push(id);
    }
    return promoted;
  }

  async joinAdmission(id, { now, maxActive, maxWaiting, ttlMs }) {
    const lease = this.admissionActive.get(id);
    if (lease !== undefined) {
      if (lease > now) {
        this.admissionActive.set(id, now + ttlMs);
        return { status: 'admitted', active: this.admissionActive.size, position: 0, waiting: this.admissionWait.size, promoted: [] };
      }
      this.admissionActive.delete(id);
    }
    if (this.admissionWait.has(id)) {
      return { status: 'waiting', active: this.admissionActive.size, position: this._waitPosition(id), waiting: this.admissionWait.size, promoted: [] };
    }
    for (const [aid, exp] of this.admissionActive) if (exp <= now) this.admissionActive.delete(aid);
    let promoted = [];
    if (this.admissionActive.size < maxActive) promoted = this._promoteAdmission(now, maxActive, ttlMs);
    let status;
    let position = 0;
    if (this.admissionActive.size < maxActive) {
      this.admissionActive.set(id, now + ttlMs);
      status = 'admitted';
    } else if (this.admissionWait.size < maxWaiting) {
      this.admissionWait.set(id, ++this.admissionSeq);
      position = this._waitPosition(id);
      status = 'waiting';
    } else {
      status = 'full';
    }
    return { status, active: this.admissionActive.size, position, waiting: this.admissionWait.size, promoted };
  }

  async leaveAdmission(id, { now, maxActive, ttlMs }) {
    this.admissionActive.delete(id);
    this.admissionWait.delete(id);
    return this._promoteAdmission(now, maxActive, ttlMs);
  }

  async promoteAdmission({ now, maxActive, ttlMs }) {
    return this._promoteAdmission(now, maxActive, ttlMs);
  }

  async isAdmitted(id, now = Date.now()) {
    const exp = this.admissionActive.get(id);
    return exp !== undefined && exp > now;
  }

  async admissionPositions(ids, now = Date.now()) {
    for (const [aid, exp] of this.admissionActive) if (exp <= now) this.admissionActive.delete(aid);
    const positions = ids.map((id) => {
      const exp = this.admissionActive.get(id);
      if (exp !== undefined && exp > now) return 0;
      return this._waitPosition(id);
    });
    return { active: this.admissionActive.size, waiting: this.admissionWait.size, positions };
  }

  async onlineStats(now = Date.now()) {
    const out = { online: 0, byGender: { man: 0, woman: 0, couple: 0, other: 0 } };
    for (const [id, exp] of this.admissionActive) {
      if (exp <= now) { this.admissionActive.delete(id); continue; }
      const u = this.users.get(id);
      if (!u) continue;
      out.online++;
      if (Object.prototype.hasOwnProperty.call(out.byGender, u.gender)) out.byGender[u.gender]++;
    }
    return out;
  }

  async dropAdmission(ids) {
    for (const id of ids) {
      this.admissionActive.delete(id);
      this.admissionWait.delete(id);
    }
  }

  async releaseConnection(ip, token) {
    const rec = this.ipStats.get(ip);
    if (!rec) return;
    rec.active.delete(token);
    if (rec.active.size === 0 && rec.recent.every((t) => Date.now() - t > 60_000)) this.ipStats.delete(ip);
  }

  async banIp(ip, banMs) { this.bans.set(ip, Date.now() + banMs); }

  /* ── users ── */
  async saveUser(user, ttlMs) { this.users.set(user.id, JSON.parse(JSON.stringify(user))); }
  async getUser(id) { return this.users.get(id) || null; }
  async getUsers(ids) { return ids.map((id) => this.users.get(id) || null); }
  async heartbeat(ids, ttlMs) {
    const now = Date.now();
    for (const id of ids) {
      const norm = this.usernameOf.get(id);
      if (!norm) continue;
      const e = this.usernames.get(norm);
      if (e && e.owner === id) e.expiresAt = now + ttlMs;
    }
  }

  /* ── rooms / queues ── */
  async getRoomId(id) { return this.roomIds.get(id) || null; }
  async getRoom(roomId) { return this.rooms.get(roomId) || null; }

  _removeFromAllQueues(id) {
    for (const q of this.queues.values()) q.delete(id);
  }

  async enqueue(id, queueName, now, { maxQueue }) {
    if (!this.users.has(id)) return { ok: false, reason: 'gone' };
    if (this.roomIds.has(id)) return { ok: false, reason: 'in-room' };
    const q = this.queues.get(queueName);
    if (!q) return { ok: false, reason: 'gone' };
    if (!q.has(id) && q.size >= maxQueue) return { ok: false, reason: 'full' };
    this._removeFromAllQueues(id);
    q.set(id, now);
    return { ok: true, joinedAt: now };
  }

  async cancelSearch(id) { this._removeFromAllQueues(id); }

  _isRecentPair(a, b, now) {
    const t = this.recentPairs.get(pairKey(a, b));
    return t !== undefined && now - t < RECENT_PAIR_MS;
  }

  async sampleQueue(queueName, perSide, excludeId, recentMs) {
    const q = this.queues.get(queueName);
    if (!q) return [];
    const entries = Array.from(q.entries());
    const picked = [...entries.slice(0, perSide), ...entries.slice(-perSide)];
    const now = Date.now();
    const seen = new Set();
    const out = [];
    for (const [id, joinedAt] of picked) {
      if (seen.has(id) || id === excludeId) continue;
      seen.add(id);
      if (!this.users.has(id) || this.roomIds.has(id)) continue;
      if (excludeId && this._isRecentPair(excludeId, id, now)) continue;
      out.push({ id, user: this.users.get(id), joinedAt });
    }
    return out;
  }

  async claimPair({ aId, bId, queueName, room, urTtlMs }) {
    const q = this.queues.get(queueName);
    if (!q || !q.has(aId) || !q.has(bId)) return false;
    if (!this.users.has(aId) || !this.users.has(bId)) return false;
    if (this.roomIds.has(aId) || this.roomIds.has(bId)) return false;
    q.delete(aId); q.delete(bId);
    this.roomIds.set(aId, room.id);
    this.roomIds.set(bId, room.id);
    this.rooms.set(room.id, room);
    return true;
  }

  async claimSpy({ askerId, d1Id, d2Id, askerQueue, discussQueue, room }) {
    const qa = this.queues.get(askerQueue);
    const qd = this.queues.get(discussQueue);
    if (!qa || !qd || !qa.has(askerId) || !qd.has(d1Id) || !qd.has(d2Id)) return false;
    for (const id of [askerId, d1Id, d2Id]) {
      if (!this.users.has(id) || this.roomIds.has(id)) return false;
    }
    qa.delete(askerId); qd.delete(d1Id); qd.delete(d2Id);
    for (const id of [askerId, d1Id, d2Id]) this.roomIds.set(id, room.id);
    this.rooms.set(room.id, room);
    return true;
  }

  _closeRoom(roomId) {
    const room = this.rooms.get(roomId);
    if (!room) return null;
    this.rooms.delete(roomId);
    for (const m of room.members) if (this.roomIds.get(m.id) === roomId) this.roomIds.delete(m.id);
    return room;
  }

  async leaveRoom(id) {
    this._removeFromAllQueues(id);
    const roomId = this.roomIds.get(id);
    this.roomIds.delete(id);
    if (!roomId) return { closed: false, room: null };
    const room = this._closeRoom(roomId);
    return { closed: !!room, room };
  }

  async nextRoom(id, targets, now) {
    const roomId = this.roomIds.get(id);
    if (!roomId) return { status: 'none', room: null };
    const room = this.rooms.get(roomId);
    if (!room) { this.roomIds.delete(id); return { status: 'missing', room: null }; }
    this._closeRoom(roomId);
    for (const t of targets) {
      this._removeFromAllQueues(t.id);
      const q = this.queues.get(t.queueName);
      if (q) q.set(t.id, now);
    }
    return { status: 'ok', room };
  }

  async disconnectUser(id) {
    this._removeFromAllQueues(id);
    this.releaseUsername(id);
    this.users.delete(id);
    const roomId = this.roomIds.get(id);
    this.roomIds.delete(id);
    if (!roomId) return { room: null };
    const room = this._closeRoom(roomId);
    return { room };
  }

  async rememberPair(a, b, ms) {
    this.recentPairs.set(pairKey(a, b), Date.now());
    if (this.recentPairs.size > 10_000) {
      const cutoff = Date.now() - RECENT_PAIR_MS;
      for (const [k, t] of this.recentPairs) if (t < cutoff) this.recentPairs.delete(k);
    }
  }

  async addReport(targetId, reporterId, ttlMs) {
    const now = Date.now();
    let rec = this.reports.get(targetId);
    if (!rec || rec.until <= now) { rec = { set: new Set(), until: now + ttlMs }; this.reports.set(targetId, rec); }
    rec.set.add(reporterId);
    rec.until = now + ttlMs;
    return rec.set.size;
  }

  /* ── usernames ── */
  _pruneUsernames(now = Date.now()) {
    for (const [norm, e] of this.usernames) {
      if (e.expiresAt <= now) {
        this.usernames.delete(norm);
        if (this.usernameOf.get(e.owner) === norm) this.usernameOf.delete(e.owner);
      }
    }
  }

  async claimUsername(uid, display, norm, ttlMs) {
    const now = Date.now();
    this._pruneUsernames(now);
    const cur = this.usernames.get(norm);
    if (cur && cur.owner !== uid) return { ok: false, reason: 'taken' };
    const old = this.usernameOf.get(uid);
    if (old && old !== norm) {
      const e = this.usernames.get(old);
      if (e && e.owner === uid) this.usernames.delete(old);
    }
    this.usernameOf.set(uid, norm);
    this.usernames.set(norm, { owner: uid, name: display, expiresAt: now + ttlMs, reservedAt: now });
    return { ok: true };
  }

  async releaseUsername(uid) {
    const norm = this.usernameOf.get(uid);
    if (!norm) return;
    const e = this.usernames.get(norm);
    if (e && e.owner === uid) this.usernames.delete(norm);
    this.usernameOf.delete(uid);
  }

  async takenUsernames(prefixNorm, limit, excludeUid) {
    const now = Date.now();
    this._pruneUsernames(now);
    let arr = [...this.usernames.entries()].filter(([, e]) => e.owner !== excludeUid);
    if (prefixNorm) {
      arr = arr.filter(([norm]) => norm.startsWith(prefixNorm));
      arr.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    } else {
      arr.sort((a, b) => b[1].reservedAt - a[1].reservedAt);
    }
    return arr.slice(0, limit).map(([norm, e]) => ({ name: e.name, norm }));
  }

  async usernamesFree(norms, uid) {
    const now = Date.now();
    return norms.map((norm) => {
      const e = this.usernames.get(norm);
      return !e || e.expiresAt <= now || e.owner === uid;
    });
  }

  /* ── housekeeping for long-lived rooms ── */
  async sweepRooms(roomMaxAgeMs) {
    const now = Date.now();
    const expired = [];
    for (const room of [...this.rooms.values()]) {
      if (now - room.createdAt > roomMaxAgeMs) {
        this._closeRoom(room.id);
        expired.push(room);
      }
    }
    return expired;
  }
}

/* ══════════════════════════════ RedisStore ══════════════════════════════ */
class RedisStore {
  constructor({ url, prefix = 'omingle:' }) {
    this.mode = 'redis';
    this.url = url;
    this.prefix = prefix;
    this.pub = null;
    this.sub = null;
    this.shas = {};
  }

  get client() { return this.pub; }
  k(part) { return this.prefix + part; }

  async init() {
    const opts = {
      url: this.url,
      socket: {
        connectTimeout: 15_000,
        keepAlive: 10_000,
        reconnectStrategy: (retries) => Math.min(250 * Math.max(1, retries), 3000),
      },
    };
    this.pub = createClient(opts);
    this.sub = this.pub.duplicate();
    const onErr = (who) => (e) => console.error(`[redis:${who}]`, e && e.message ? e.message : e);
    this.pub.on('error', onErr('cmd'));
    this.sub.on('error', onErr('sub'));
    await Promise.all([this.pub.connect(), this.sub.connect()]);
    // Load Lua scripts once; EVALSHA is used on every call with EVAL fallback.
    for (const [name, src] of Object.entries(LUA)) {
      try { this.shas[name] = await this.pub.scriptLoad(src); } catch (e) { this.shas[name] = null; }
    }
  }

  async close() {
    try { await this.sub.quit(); } catch {}
    try { await this.pub.quit(); } catch {}
  }

  async ping() {
    try { return (await this.pub.ping()) === 'PONG'; } catch { return false; }
  }

  async _run(name, keys, args) {
    const opts = { keys, arguments: args.map(String) };
    const sha = this.shas[name];
    if (sha) {
      try { return await this.pub.evalSha(sha, opts); }
      catch (e) {
        if (!String(e && e.message).includes('NOSCRIPT')) throw e;
      }
    }
    this.shas[name] = await this.pub.scriptLoad(LUA[name]);
    return this.pub.evalSha(this.shas[name], opts);
  }

  /* ── connections / anti-abuse ── */
  async admitConnection(ip, token, { maxConns, newPerMin, blockMs, activeTtlMs, windowMs = 60_000 }) {
    const res = await this._run('admit',
      [this.k(`ban:${ip}`), this.k(`block:${ip}`), this.k(`ipa:${ip}`), this.k(`ipr:${ip}`)],
      [Date.now(), token, activeTtlMs, maxConns, newPerMin, windowMs, blockMs]);
    return res === 'ok' ? { allowed: true } : { allowed: false, reason: String(res) };
  }

  async touchConnections(list, activeTtlMs) {
    if (!list.length) return;
    const now = Date.now();
    const m = this.pub.multi();
    for (const { ip, token } of list) {
      const key = this.k(`ipa:${ip}`);
      m.zAdd(key, [{ score: now + activeTtlMs, value: token }], { XX: true });
      m.pExpire(key, activeTtlMs + 5000);
    }
    await m.exec();
  }

  async releaseConnection(ip, token) {
    await this.pub.zRem(this.k(`ipa:${ip}`), token);
  }

  async banIp(ip, banMs) {
    await this.pub.set(this.k(`ban:${ip}`), '1', { PX: banMs });
  }

  /* ── users ── */
  async saveUser(user, ttlMs) {
    await this.pub.set(this.k(`u:${user.id}`), JSON.stringify(user), { PX: ttlMs });
  }

  async _parseUser(raw) {
    if (!raw) return null;
    try { return JSON.parse(raw); } catch { return null; }
  }

  async getUser(id) { return this._parseUser(await this.pub.get(this.k(`u:${id}`))); }

  async getUsers(ids) {
    if (!ids.length) return [];
    const m = this.pub.multi();
    for (const id of ids) m.get(this.k(`u:${id}`));
    const res = await m.exec();
    return (res || []).map((raw) => this._parseUser(raw));
  }

  async heartbeat(ids, ttlMs, now = Date.now()) {
    if (!ids.length) return;
    const CHUNK = 200;
    for (let i = 0; i < ids.length; i += CHUNK) {
      const chunk = ids.slice(i, i + CHUNK);
      await this._run('heartbeat', [this.k('adm:active')], [this.prefix, ttlMs, now, ...chunk]);
    }
  }

  /* ── admission queue (active-slot cap + FIFO waiting room) ── */
  _admissionKeys() { return [this.k('adm:active'), this.k('adm:wait')]; }

  async joinAdmission(id, { now, maxActive, maxWaiting, ttlMs }) {
    const res = await this._run('joinAdmission', this._admissionKeys(),
      [this.prefix, id, now, maxActive, maxWaiting, ttlMs]);
    return {
      status: String(res && res[0]),
      active: Number(res && res[1]) || 0,
      position: Number(res && res[2]) || 0,
      waiting: Number(res && res[3]) || 0,
      promoted: (res || []).slice(4).filter(Boolean).map(String),
    };
  }

  async leaveAdmission(id, { now, maxActive, ttlMs }) {
    const res = await this._run('leaveAdmission', this._admissionKeys(), [this.prefix, id, now, maxActive, ttlMs]);
    return Array.isArray(res) ? res.filter(Boolean).map(String) : [];
  }

  async promoteAdmission({ now, maxActive, ttlMs }) {
    const res = await this._run('promoteAdmission', this._admissionKeys(), [this.prefix, now, maxActive, ttlMs]);
    return Array.isArray(res) ? res.filter(Boolean).map(String) : [];
  }

  async isAdmitted(id, now = Date.now()) {
    const raw = await this.pub.zScore(this.k('adm:active'), id);
    return raw !== null && Number(raw) > now;
  }

  async admissionPositions(ids, now = Date.now()) {
    const res = await this._run('admissionPositions', this._admissionKeys(), [now, ...ids]);
    const out = {
      active: Number(res && res[0]) || 0,
      waiting: Number(res && res[1]) || 0,
      positions: [],
    };
    for (let i = 2; i < (res || []).length; i++) out.positions.push(Number(res[i]));
    return out;
  }

  async onlineStats(now = Date.now()) {
    const res = await this._run('onlineStats', [this.k('adm:active')], [this.prefix, now]);
    return {
      online: Number(res && res[0]) || 0,
      byGender: {
        man: Number(res && res[1]) || 0,
        woman: Number(res && res[2]) || 0,
        couple: Number(res && res[3]) || 0,
        other: Number(res && res[4]) || 0,
      },
    };
  }

  async dropAdmission(ids) {
    if (!ids.length) return;
    await this._run('dropAdmission', this._admissionKeys(), ids);
  }

  /* ── rooms / queues ── */
  async getRoomId(id) { return (await this.pub.get(this.k(`ur:${id}`))) || null; }

  async getRoom(roomId) {
    const raw = await this.pub.get(this.k(`r:${roomId}`));
    if (!raw) return null;
    try { return JSON.parse(raw); } catch { return null; }
  }

  async enqueue(id, queueName, now, { maxQueue, ttlMs = 120_000 }) {
    const res = await this._run('enqueue', [this.k(`u:${id}`)], [this.prefix, id, queueName, now, maxQueue, ttlMs]);
    return res === 'ok' ? { ok: true, joinedAt: now } : { ok: false, reason: String(res) };
  }

  async cancelSearch(id) {
    await this._run('cancelSearch', [this.k(`u:${id}`)], [this.prefix, id]);
  }

  async sampleQueue(queueName, perSide, excludeId, recentMs) {
    const qk = this.k(`q:${queueName}`);
    const m = this.pub.multi();
    m.zRangeWithScores(qk, 0, perSide - 1);
    m.zRangeWithScores(qk, -perSide, -1);
    const [head, tail] = await m.exec();
    const map = new Map(); // id -> joinedAt (oldest first)
    for (const e of [...(head || []), ...(tail || [])]) {
      if (e.value !== excludeId && !map.has(e.value)) map.set(e.value, Number(e.score));
    }
    if (!map.size) return [];
    const ids = [...map.keys()];
    const p = this.pub.multi();
    for (const id of ids) {
      p.get(this.k(`u:${id}`));
      p.exists(this.k(`ur:${id}`));
      if (excludeId) p.exists(this.k(`rp:${pairKey(excludeId, id)}`));
    }
    const res = await p.exec();
    const step = excludeId ? 3 : 2;
    const out = [];
    for (let i = 0; i < ids.length; i++) {
      const raw = res[i * step];
      const inRoom = res[i * step + 1];
      const recent = excludeId ? res[i * step + 2] : 0;
      if (!raw || inRoom !== 0 || recent !== 0) continue;
      const user = await this._parseUser(raw);
      if (user) out.push({ id: ids[i], user, joinedAt: map.get(ids[i]) });
    }
    return out;
  }

  async claimPair({ aId, bId, queueName, room, urTtlMs, roomTtlMs }) {
    const res = await this._run('claimPair', [
      this.k(`q:${queueName}`),
      this.k(`u:${aId}`), this.k(`ur:${aId}`),
      this.k(`u:${bId}`), this.k(`ur:${bId}`),
      this.k(`r:${room.id}`),
    ], [this.prefix, aId, bId, room.id, JSON.stringify(room), urTtlMs, roomTtlMs]);
    return res === 1;
  }

  async claimSpy({ askerId, d1Id, d2Id, askerQueue, discussQueue, room, urTtlMs, roomTtlMs }) {
    const res = await this._run('claimSpy', [
      this.k(`q:${askerQueue}`), this.k(`q:${discussQueue}`),
      this.k(`u:${askerId}`), this.k(`ur:${askerId}`),
      this.k(`u:${d1Id}`), this.k(`ur:${d1Id}`),
      this.k(`u:${d2Id}`), this.k(`ur:${d2Id}`),
      this.k(`r:${room.id}`),
    ], [this.prefix, askerId, d1Id, d2Id, room.id, JSON.stringify(room), urTtlMs, roomTtlMs]);
    return res === 1;
  }

  async leaveRoom(id) {
    const res = await this._run('leaveRoom', [this.k(`ur:${id}`)], [this.prefix, id]);
    const closed = Number(res && res[0]) === 1;
    let room = null;
    if (closed && res[1]) { try { room = JSON.parse(res[1]); } catch {} }
    return { closed, room };
  }

  async nextRoom(id, targets, now) {
    const args = [this.prefix, id, now];
    for (const t of targets) args.push(t.id, t.queueName);
    const res = await this._run('nextRoom', [this.k(`ur:${id}`)], args);
    const code = Number(res && res[0]);
    if (code === 0) return { status: 'none', room: null };
    if (code === 2) return { status: 'missing', room: null };
    let room = null;
    try { room = JSON.parse(res[1]); } catch {}
    return { status: 'ok', room };
  }

  async disconnectUser(id) {
    const res = await this._run('disconnectUser', [this.k(`ur:${id}`)], [this.prefix, id]);
    if (Number(res && res[0]) !== 1) return { room: null };
    let room = null;
    try { room = JSON.parse(res[1]); } catch {}
    return { room };
  }

  async rememberPair(a, b, ms) {
    await this.pub.set(this.k(`rp:${pairKey(a, b)}`), '1', { PX: ms });
  }

  async addReport(targetId, reporterId, ttlMs) {
    const n = await this._run('addReport', [this.k(`rep:${targetId}`)], [reporterId, ttlMs]);
    return Number(n) || 0;
  }

  /* ── usernames ── */
  async claimUsername(uid, display, norm, ttlMs) {
    const res = await this._run('claimUsername', [
      this.k(`uname:${norm}`), this.k(`unameof:${uid}`),
      this.k('unamelex'), this.k('unamerecent'),
    ], [uid, display, norm, Date.now(), ttlMs, this.prefix]);
    return res === 1 ? { ok: true } : { ok: false, reason: 'taken' };
  }

  async releaseUsername(uid) {
    await this._run('releaseUsername', [this.k(`unameof:${uid}`)], [uid, this.prefix]);
  }

  async takenUsernames(prefixNorm, limit, excludeUid) {
    let norms;
    if (prefixNorm) {
      // Lexicographic prefix scan on the 0-scored set. \u{10FFFF} is above any valid char.
      norms = await this.pub.zRangeByLex(
        this.k('unamelex'), `[${prefixNorm}`, `[${prefixNorm}\u{10FFFF}`,
        { LIMIT: { offset: 0, count: limit * 4 } }
      );
    } else {
      norms = await this.pub.zRevRange(this.k('unamerecent'), 0, limit * 4 - 1);
    }
    if (!norms || !norms.length) return [];
    const m = this.pub.multi();
    for (const n of norms) m.get(this.k(`uname:${n}`));
    const res = await m.exec();
    const out = [];
    for (let i = 0; i < norms.length && out.length < limit; i++) {
      const raw = res[i];
      if (!raw) continue;
      try {
        const o = JSON.parse(raw);
        if (o && o.id !== excludeUid && o.name) out.push({ name: o.name, norm: norms[i] });
      } catch {}
    }
    return out;
  }

  async usernamesFree(norms, uid) {
    if (!norms.length) return [];
    const m = this.pub.multi();
    for (const n of norms) m.get(this.k(`uname:${n}`));
    const res = await m.exec();
    return norms.map((_, i) => {
      const raw = res[i];
      if (!raw) return true;
      try { const o = JSON.parse(raw); return !o || o.id === uid; } catch { return true; }
    });
  }

  async sweepRooms() { return []; } // Redis TTLs expire rooms automatically
}

function createStore({ redisUrl, prefix } = {}) {
  if (redisUrl) return new RedisStore({ url: redisUrl, prefix: prefix || 'omingle:' });
  return new MemoryStore();
}

module.exports = {
  createStore,
  queueNameFor,
  QUEUE_NAMES,
  RECENT_PAIR_MS,
  pairKey,
  MemoryStore,
  RedisStore,
};
