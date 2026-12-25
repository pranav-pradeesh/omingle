# Omingle — 18+ random text & video chat with smart matching

Omegle-style anonymous chat: **text**, **video** (P2P WebRTC) and **Spy** mode, matched by gender preference + shared interests. No accounts, no signup, no database — profile preferences live in the browser (`localStorage`) and every visit is assigned a fresh, unique chat ID automatically.

## Features

- **Auto-assigned unique ID**: on every page open the client creates a random `Guest-XXXX-XXXX` ID and the server atomically reserves it for that socket, case-insensitively, across all nodes. No name picker, no duplicate active names, no taken-name list to manage. If an ID ever collides, the client immediately generates and claims a new one.
- **Matchmaking score**: bidirectional gender/interest fit (weight 3) → one-way after 45s → fairness unlock after 90s; shared-interest overlap up to +1.5; wait-time bonus. No instant rematch with the same person (3-min cooldown). Candidates are sampled from both ends of each queue (oldest + newest, `MATCH_SAMPLE` per side).
- **Text chat**: end-to-end encrypted — per-match ECDH P-256 → HKDF → AES-256-GCM. Server only relays ciphertext; nothing is logged. Both sides see the same session code (verify it matches).
- **Video chat**: peer-to-peer WebRTC (DTLS-SRTP), media never touches the server. Mic / camera toggles. **"Blur my face"** blurs your own outgoing camera feed (canvas-processed track) so the stranger sees a blurred you.
- **Spy mode — two roles**:
  - **Ask & watch**: write a question (5+ chars), get matched with two discussants, read their encrypted discussion silently; the spy can never send messages.
  - **Join as discussant**: no question needed — join another discussant and a silent spy; the question is revealed on match. Both roles can report the other party.
- **Typing indicator, Next / Stop / Report** (3 unique reports on one IP → 10-min ban), moderated / unmoderated sections, partner profile card (ID, age, bio, shared interests).
- **Bot & abuse protection**: SHA-256 proof-of-work handshake, browser User-Agent gate, per-IP concurrent connection caps + per-IP connection-rate caps with auto-block, per-socket event throttle, message flood guard, payload caps, strict CSP/security headers, queue caps, stale-room sweeps.
- **Screenshot deterrence (exam-site style)**: PrintScreen / Alt+PrintScreen / Ctrl+Shift+S / Cmd+Shift+3-4-5 / Ctrl+P / Ctrl+S / Ctrl+U / F12 / DevTools shortcuts blocked, copy / cut / context-menu / selection / drag blocked, printing disabled. *OS-level tools (Win+Shift+S snipping, phone camera, a second device) cannot be blocked by any website.*

## Architecture — memory or horizontally scalable Redis mode

| File | Purpose |
|---|---|
| `server.js` | Express + Socket.IO backend: PoW handshake, anti-abuse, matchmaking, encrypted relay, WebRTC signaling, reports/bans. |
| `lib/store.js` | Shared-state layer. `MemoryStore` for single-process default; `RedisStore` (atomic Lua scripts + TTLs) for multi-node. |
| `public/` | Static frontend (also served by the backend): `index.html`, `style.css`, `app.js`, `config.js`, `vercel.json`. |
| `test/smoke.js` | Single-node E2E test: PoW gate, 18+ gate, unique usernames, matchmaking, E2E relay, report, spy roles. |
| `test/cluster.js` | Two-node test against the same Redis: cross-node uniqueness, matching, encrypted relay, Next, reports/ban. |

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
| `ALLOWED_ORIGINS` | `*` | Comma-separated frontend origins, e.g. `https://omingle.vercel.app`. Lock this in production. |
| `POW_DIFFICULTY` | `14` | Proof-of-work bits (0–24). Higher = harder for bots, slower connect. |
| `MAX_QUEUE` | `1000000` (Redis) / `5000` (memory) | Per-queue cap. |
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

### 3. Backend → Render (free Web Service)
1. [render.com](https://render.com) → **New → Web Service** → connect `pranav-pradeesh/omingle`.
2. Settings: Root Directory empty · Runtime Node · Build Command `npm install` · Start Command `npm start` · Instance Type Free.
3. Environment: add `REDIS_URL` (if using Redis mode), `ALLOWED_ORIGINS` (after Vercel deploy), optionally `POW_DIFFICULTY`, `REDIS_PREFIX`.
4. Deploy → copy the URL (e.g. `https://omingle-xxxx.onrender.com`). Check `GET /healthz` → `{"ok":true,"realtime":"redis"|"memory"}`.

### 4. Frontend → Vercel (free Hobby)
1. [vercel.com/new](https://vercel.com/new) → import the repo.
2. Root Directory: `public` · Framework Preset: Other · Build Command: empty · Output Directory: default.
3. In `public/config.js` set `backendUrl: "https://omingle-xxxx.onrender.com"` (no trailing slash) → commit → push.
4. Lock CORS on Render: `ALLOWED_ORIGINS=https://your-app.vercel.app` (comma-separate preview domains too if needed).
5. `public/vercel.json` CSP already allows `https://*.onrender.com` / `wss://*.onrender.com` for scripts + WebSocket connections. For another backend domain, add it to `script-src` and `connect-src` there.

Note: **Vercel Hobby** is for non-commercial use per Vercel's terms; a commercial deployment needs an appropriate plan.

## Scaling with Redis (what the code does vs what free tiers allow)

What is ready in the code:
- Stateless nodes: no in-process session state required in Redis mode; all state transitions are atomic Lua scripts (`claimPair`, `claimSpy`, `leaveRoom`, `nextRoom`, `disconnectUser`, username claim/release, IP admission, reports).
- WebSocket-only transport → no sticky sessions; the Socket.IO Redis adapter fans events out across nodes.
- TTLs + heartbeat leases for ephemeral users/rooms/IDs/IP admissions; queue sampling is bounded by `MATCH_SAMPLE`.
- Per-socket serialization queues prevent same-socket race conditions; cross-node conflicts are resolved atomically by Redis.

What free tiers actually support (honest):
- **Render Free**: one sleeping instance sharing ~0.1 CPU / 512 MB; it spins down after ~15 min idle (first load takes ~1 min to wake). This cannot serve crores of users — not even close.
- **Upstash Free** (250 MB, 500K commands/month, 10 GB bandwidth) and **Redis Cloud Free** (30 MB, 30 connections, ~100 ops/s): every match/queue/relay step performs several Redis operations (including Redis adapter pub/sub and internal script work); a high-traffic app exhausts these quotas within days or hours, and free connection/throughput caps become the bottleneck first.
- **Crores of users (millions concurrent)** requires paid infrastructure: multiple sized app replicas behind a WebSocket-capable load balancer, a paid/clustered Redis deployment (with hash-tagged keys for Redis Cluster), TURN servers for restrictive networks, monitoring and moderation staffing/automation. The code is structured to scale horizontally, but the free tiers above are for prototypes/small communities only.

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
