# Omingle — 18+ random text & video chat with smart matching

Omegle-style anonymous chat: **text**, **video** (P2P WebRTC) and **Spy** mode, matched by gender preference + shared interests. No accounts, no signup, no database — profile preferences live in the browser (`localStorage`) and every visit is assigned a fresh, unique chat ID automatically.

## Features

- **Auto-assigned unique ID**: on every page open the client creates a random `Guest-XXXX-XXXX` ID and the server atomically reserves it for that socket, case-insensitively, across all nodes. No name picker, no duplicate active names, no taken-name list to manage. If an ID ever collides, the client immediately generates and claims a new one.
- **Matchmaking score**: strict mutual gender choice — both users' "Interested in" preference must accept the other's gender (pick **Everyone** to opt into all genders); waiting never widens or overrides that choice. Shared-interest overlap adds up to +1.5 and wait time adds a small starvation bonus among eligible pairs. No instant rematch with the same person (3-min cooldown). Candidates are sampled from both ends of each queue (oldest + newest, `MATCH_SAMPLE` per side).
- **Text chat**: end-to-end encrypted — per-match ECDH P-256 → HKDF → AES-256-GCM. Server only relays ciphertext; nothing is logged. Both sides see the same session code (verify it matches).
- **Video chat**: peer-to-peer WebRTC (DTLS-SRTP), media never touches the server. Mic / camera toggles.
- **Live online count + availability notice**: the lobby topbar shows how many people are online right now, pushed by the server every 4 s (`STATS_PUSH_MS`) while connected. Under “Interested in”, the lobby shows how many of the gender you picked are online (excluding you); if there are none it warns **“⚠ No men/women/couples/other users are online right now”**. While searching, that same notice stays visible until someone of your chosen gender joins. Counts are admitted active connections only — waiting-room users are not included.
- **Admission queue / waiting room**: at most `MAX_ACTIVE_USERS` connected users are admitted at once (holding an active slot across lobby → searching → chat). Extra users join a FIFO waiting room (up to `MAX_WAITING_USERS`) and see their live place in line; they are admitted automatically the moment an active user disconnects. If the waiting room is also full, the connection is rejected with a “Try again” screen. Waiting users cannot search (server enforces `WAITING`), and a seat is never freed just for returning to the lobby — only disconnect / kick / ban / graceful shutdown release it.
- **Spy mode — two roles**:
  - **Ask & watch**: write a question (5+ chars), get matched with two discussants, read their encrypted discussion silently; the spy can never send messages.
  - **Join as discussant**: no question needed — join another discussant and a silent spy; the question is revealed on match. Both roles can report the other party.
- **Typing indicator, Next / Stop / Report** (3 unique reports on one IP → 10-min ban), moderated / unmoderated sections, partner profile card (ID, age, bio, shared interests).
- **No selling exclusives**: the home page states clearly that selling exclusives is forbidden — everyone comes here to enjoy with strangers, not to buy stuff.
- **Bot & abuse protection**: SHA-256 proof-of-work handshake, browser User-Agent gate, per-IP concurrent connection caps + per-IP connection-rate caps with auto-block, per-socket event throttle, message flood guard, payload caps, strict CSP/security headers, queue caps, stale-room sweeps.
- **Screenshot deterrence (exam-site style)**: PrintScreen / Alt+PrintScreen / Ctrl+Shift+S / Cmd+Shift+3-4-5 / Ctrl+P / Ctrl+S / Ctrl+U / F12 / DevTools shortcuts blocked, copy / cut / context-menu / selection / drag blocked, printing disabled. *OS-level tools (Win+Shift+S snipping, phone camera, a second device) cannot be blocked by any website.*

## Architecture — memory or horizontally scalable Redis mode

| File | Purpose |
|---|---|
| `server.js` | Express + Socket.IO backend: PoW handshake, admission queue, anti-abuse, matchmaking, encrypted relay, WebRTC signaling, reports/bans. |
| `lib/store.js` | Shared-state layer. `MemoryStore` for single-process default; `RedisStore` (atomic Lua scripts + TTLs) for multi-node; includes the admission queue (`adm:active` / `adm:wait`). |
| `lib/matching.js` | Pure matchmaking score: strict mutual gender choice + shared-interest overlap + wait-time bonus (unit-tested via `test/smoke.js`). |
| `public/` | Static frontend (also served by the backend): `index.html`, `style.css`, `app.js`, `config.js`. |
| `test/smoke.js` | Single-node E2E test: strict gender matching unit checks, PoW gate, 18+ gate, unique usernames, matchmaking, E2E relay, report, spy roles, admission queue (waits / queue-full / promotion), live online stats. |
| `test/cluster.js` | Two-node test against the same Redis: cross-node uniqueness, matching, encrypted relay, Next, admission cap + FIFO waiting room + cross-node promotion, live online stats, reports/ban. |

- **Without `REDIS_URL` (default)**: everything lives in one process's memory. Zero extra setup.
- **With `REDIS_URL`**: users, rooms, queues, IP admission, reports and ID reservations live in Redis; Socket.IO's Redis adapter relays events between nodes. The server accepts **WebSocket-only** transport (the browser client also connects with `transports: ['websocket']`), so any node can serve any socket — **no sticky sessions required**. Cross-node disconnects (`io.in(id).disconnectSockets(true)`) and room events work through the adapter.

Redis keys are namespaced by `REDIS_PREFIX` (default `omingle:`). The Lua scripts assume a single standalone Redis / managed Redis endpoint (Upstash, Redis Cloud, etc.); for Redis Cluster they would need hash-tag key grouping.

## Run locally

```bash
npm install
npm start          # http://localhost:3000
```

Leave `public/config.js` `backendUrl: ""` — the backend serves the frontend, same origin. Open two browser tabs/windows to chat with yourself. Each tab gets its own auto ID.

```bash
npm test           # in-memory end-to-end smoke test
```

### Redis / multi-node tests

```bash
# PowerShell: load your Redis URL from an env var or local secret file (never commit it)
$env:REDIS_URL = "rediss://default:<password>@<host>:<port>"
$env:REDIS_PREFIX = "omingle:test:smoke$(Get-Date -Format 'HHmmss'):"   # optional unique prefix
node test/smoke.js

$env:REDIS_PREFIX = "omingle:test:cluster$(Get-Date -Format 'HHmmss'):"
npm run test:cluster   # starts two nodes on ports 3131/3132, cleans up its prefixed keys
```

`test/cluster.js` creates keys only under its unique `REDIS_PREFIX` and deletes them at the end. Use a fresh prefix per run against shared/free Redis.

## Environment variables (Render)

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | Render sets this automatically. |
| `REDIS_URL` | *(unset)* | Enables Redis mode (e.g. `rediss://default:...@host:port`). Unset = single-process in-memory mode. |
| `REDIS_PREFIX` | `omingle:` | Key namespace in Redis; also namespaces the Socket.IO adapter. Use a unique prefix per environment/staging. |
| `ALLOWED_ORIGINS` | `*` | Comma-separated frontend origins, e.g. `https://omingle.onrender.com` (same origin as the backend). Lock this in production. |
| `POW_DIFFICULTY` | `14` | Proof-of-work bits (0–24). Higher = harder for bots, slower connect. |
| `MAX_ACTIVE_USERS` | `100` | Admission cap: max concurrent connected users holding an active slot (clamped 1–1,000,000). |
| `MAX_WAITING_USERS` | `1000` | FIFO waiting-room size beyond the active cap (clamped 0–1,000,000). `0` disables waiting; extras are rejected + disconnected. |
| `MAX_QUEUE` | `1000000` (Redis) / `5000` (memory) | Per-queue cap for searching users. |
| `MATCH_SAMPLE` | `48` | Candidates sampled per side of each queue (4–256). |
| `SSL_KEY` / `SSL_CERT` | *(unset)* | Optional TLS termination inside Node (not needed on Render, which terminates TLS). |

Never commit `REDIS_URL` or any `.env` file — `.gitignore` excludes them.

## Publish — free-tier friendly

### 1. GitHub
```bash
git add .
git commit -m "..."
git push origin main
```
The repo is already wired to `https://github.com/pranav-pradeesh/omingle.git` (branch `main`).

### 2. Redis (free) — needed for multi-node / production mode
- **Upstash** free: create a Redis database → copy the TLS URL (`rediss://...`). Free tier: 250 MB storage, 500K commands/month, 10 GB bandwidth — enough for prototyping/small traffic only.
- **Redis Cloud** free: 30 MB, 30 connections, ~100 ops/s — also small-traffic only.
- Set `REDIS_URL` (and optionally `REDIS_PREFIX`) in Render → Environment. Without it Render runs in single-process memory mode (fine for a demo, but state is lost on restart and cannot be shared across instances).

### 3. App (backend + frontend) → Render (free Web Service)
1. [render.com](https://render.com) → **New → Web Service** → connect `pranav-pradeesh/omingle`.
2. Settings: Root Directory empty · Runtime Node · Build Command `npm install` · Start Command `npm start` · Instance Type Free.
3. Environment: add `REDIS_URL` (recommended; enables Redis mode), `ALLOWED_ORIGINS=https://<your-service>.onrender.com`, and optionally `REDIS_PREFIX` (use a unique prefix per environment), `POW_DIFFICULTY`, `MAX_ACTIVE_USERS`, `MAX_WAITING_USERS`, `MAX_QUEUE`, `MATCH_SAMPLE`. Do **not** set `PORT` (Render provides it) or `SSL_*` (Render terminates TLS).
4. Deploy → copy the URL (e.g. `https://omingle-xxxx.onrender.com`). The same service serves the frontend **and** `/socket.io`; `public/config.js` keeps `backendUrl: ""` (same-origin), so no separate frontend deployment is needed. Check `GET /healthz` → `{"ok":true,"realtime":"redis"|"memory"}`.
5. Lock CORS on Render to that exact URL: `ALLOWED_ORIGINS=https://omingle-xxxx.onrender.com`.

Render Free sleeps after ~15 min idle and restarts wipe in-memory state; in Redis mode, admission leases for a dead node expire via the heartbeat sweep, so users are not locked out for long after a restart.

## Scaling with Redis (what the code does vs what free tiers allow)

What is ready in the code:
- Stateless nodes: no in-process session state required in Redis mode; all state transitions are atomic Lua scripts (`claimPair`, `claimSpy`, `leaveRoom`, `nextRoom`, `disconnectUser`, username claim/release, IP admission, reports, admission join/leave/promote).
- WebSocket-only transport → no sticky sessions; the Socket.IO Redis adapter fans events out across nodes (including cross-node admission promotion and disconnects).
- TTLs + heartbeat leases for ephemeral users/rooms/IDs/IP admissions/active-slot leases; queue sampling is bounded by `MATCH_SAMPLE`.
- Per-socket serialization queues prevent same-socket race conditions; cross-node conflicts are resolved atomically by Redis.
- Admission active-slot leases are refreshed every heartbeat (25 s) and reclaimed by a promote sweep when a node crashes; graceful shutdown releases that node's slots/places immediately.

What free tiers actually support (honest):
- **Render Free**: one sleeping instance sharing ~0.1 CPU / 512 MB; it spins down after ~15 min idle (first load takes ~1 min to wake). This cannot serve crores of users — not even close.
- **Upstash Free** (250 MB, 500K commands/month, 10 GB bandwidth) and **Redis Cloud Free** (30 MB, 30 connections, ~100 ops/s): every match/queue/relay step performs several Redis operations (including Redis adapter pub/sub and internal script work); a high-traffic app exhausts these quotas within days or hours, and free connection/throughput caps become the bottleneck first.
- **Crores of users (millions concurrent)** requires paid infrastructure: multiple sized app replicas behind a WebSocket-capable load balancer, a paid/clustered Redis deployment (with hash-tagged keys for Redis Cluster), TURN servers for restrictive networks, monitoring and moderation staffing/automation. The code is structured to scale horizontally, but the free tiers above are for prototypes/small communities only.

## Admission queue (waiting room)

- After the PoW handshake, each verified socket asks the shared store for admission. At most `MAX_ACTIVE_USERS` sockets hold an active slot; the next `MAX_WAITING_USERS` sockets wait in strict FIFO order (waiting ZSET score = `INCR adm:seq`). Anyone beyond both caps gets `{status:'full'}`, sees the “Omingle is at capacity” screen with a **Try again** button, and is disconnected.
- Waiting sockets see their live place `#N`, active count/capacity, waiting count and their own ID. Positions are pushed every **2.5 s** (`QUEUE_PUSH_MS`); when promoted the overlay closes and a toast confirms they're in. “Try again” reconnects using the same socket and rejoins the queue if a spot is still closed.
- A waiting socket cannot search: the server rejects `find` with an `error-msg` `code: "WAITING"`. Returning to the lobby / pressing Stop does **not** release the active slot — only disconnect (closing the tab), connection loss, kick or ban does. On disconnect the next waiter is promoted immediately via `io.to(id)` (cross-node through the Redis adapter).
- Active-slot leases last 120 s (`ADMIT_TTL_MS = USER_TTL_MS`, refreshed every 25 s heartbeat). Each heartbeat also runs a promote sweep that reclaims expired leases from crashed nodes and drops stale waiters whose user record (`u:<id>`) has expired. Graceful shutdown (`SIGTERM`/`SIGINT`) removes this node's active/waiting entries and promotes the next waiters so a restart does not block users for the lease duration.
- Redis keys: `adm:active` (ZSET, score = lease expiry ms), `adm:wait` (ZSET, score = join sequence), `adm:seq` (sequence counter). Memory mode implements identical semantics in-process.
- **Capacity note:** an active slot = an admitted connected socket (lobby, searching or chatting), not only a live chat. The defaults (`100` active + `1000` waiting) are sized as a server-load cap, not a small room. Set `MAX_ACTIVE_USERS` to what your instance/Redis plan can hold; remember `MAX_IP_CONNS=5` per IP also applies.

## Live online count & availability notice

- **Server payload:** `online-stats` = `{ online, byGender: { man, woman, couple, other }, you: { gender } }`. `online` counts admitted active connections that still have a live user record (`adm:active` ∩ `u:<id>`); waiting-room sockets are not counted. `you.gender` is that client's currently stored gender (or `null` before its first search), so the client can exclude itself without any guesswork.
- **When it is pushed:** once right after admission (`hello`), and every **4 s** (`STATS_PUSH_MS`) to this node's verified connected clients — but only while the node has at least one verified client, so idle instances do not poll Redis. Redis mode computes it in one Lua script (`onlineStats`), which reads `adm:active` and the users' records.
- **Home page (lobby):** the topbar badge shows **“N online now”** live, and the row under the hero shows each gender's live count — **Men · Women · Couples · Other** — excluding yourself (the one you're interested in is highlighted). The line under **Interested in** shows how many of the selected gender are online (e.g. “● 3 women online now”). Choosing **Everyone** counts everyone except you.
- **Nobody available:** if the count for the selected gender is `0`, the lobby warns **“⚠ No men/women/couples/other users are online right now”**. While searching, the same warning stays pinned above the chat as **“⚠ No … are online right now — you'll be connected the moment someone joins.”** It disappears as soon as someone of that gender comes online.
- Counts are aggregate only: the server never sends IDs, names or profiles of other online users.

## Security model (short)

- Text: E2E encrypted in the browser; the server holds no keys and logs no message content. Video/audio: P2P WebRTC, encrypted in transit, never routed through the server.
- Profile (age, bio, gender, interested gender, interests): stored **only on the user's device** in `localStorage` and sent transiently for matchmaking. A new random chat ID is generated per page open and reserved only while connected; nothing persists after disconnect/expiry.
- No accounts, no database, no admin panel, no chat history.
- Bans and rate limits are tracked in the shared store (Redis in Redis mode) so they hold across every node.

## Known limits (honest)

- A website cannot stop OS-level screenshots (Win+Shift+S, macOS Cmd+Shift+4, phone camera, another device). The app blocks in-browser shortcuts/copy/selection/print; nothing can block the OS.
- Proof-of-work + UA gate + rate limits stop scripted bots and floods; a well-funded browser-driving bot farm is out of scope for a free, login-less app.
- STUN-only WebRTC: some restrictive/symmetric-NAT networks need a TURN server (not included to stay free); text chat still works.
- Redis mode's Lua scripts are standalone-Redis compatible, not yet Redis Cluster hash-tag adapted.
