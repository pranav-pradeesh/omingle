# Omingle — 18+ random text & video chat with smart matching

Omegle-style anonymous chat: **text**, **video** (P2P WebRTC) and **Spy Question** mode, matched by gender preference + shared interests. No accounts, no database — profile lives in the browser (`localStorage`).

## Features

- **Matchmaking score**: bidirectional gender/interest fit (weight 3) → one-way after 45s → fairness unlock after 90s; shared-interest overlap up to +1.5; wait-time bonus. No instant rematch with the same person (3-min cooldown).
- **Text chat**: end-to-end encrypted — per-match ECDH P-256 → HKDF → AES-256-GCM. Server only relays ciphertext; nothing is logged. Both sides see the same session code (verify it matches).
- **Video chat**: peer-to-peer WebRTC (DTLS-SRTP), media never touches the server. Mic / camera toggles. **"Blur my face"** toggle blurs your own outgoing camera feed (canvas-processed track) so the stranger sees a blurred you.
- **Spy mode**: ask a question, watch two strangers discuss it. Discussants see the question and know a spy is watching.
- **Typing indicator, Next / Stop / Report** (3 unique reports on one IP → 10-min ban), moderated / unmoderated sections, profile card (username, age, bio, shared interests).
- **Bot & abuse protection**: SHA-256 proof-of-work handshake, browser UA gate, per-IP connection caps + flood auto-block, per-socket event throttle, message flood guard, payload caps, strict CSP/security headers, queue caps, stale-room sweeps.
- **Screenshot deterrence (exam-site style)**: PrintScreen / Alt+PrintScreen / Ctrl+Shift+S / Cmd+Shift+3-4-5 / Ctrl+P / Ctrl+S / Ctrl+U / F12 / DevTools shortcuts blocked, copy / cut / context-menu / selection / drag blocked, printing disabled. *OS-level tools (Win+Shift+S snipping, phone camera, a second device) cannot be blocked by any website.*

## Files

```
server.js            Render backend: matchmaking, encrypted relay, WebRTC signaling, PoW + anti-abuse
package.json         start: node server.js · test: node test/smoke.js
public/              Vercel static frontend (also served by the backend for local dev)
  index.html  style.css  app.js  config.js  vercel.json
test/smoke.js        E2E test: PoW gate, 18+ gate, matching, E2E relay, report flow
```

## Run locally

```bash
npm install
npm start          # http://localhost:3000
```

Leave `public/config.js` `backendUrl: ""` — the backend serves the frontend, same origin. Open two browser tabs/windows to chat with yourself.

```bash
npm test           # end-to-end smoke test
```

## Environment variables (Render)

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | Render sets this automatically |
| `ALLOWED_ORIGINS` | `*` | Comma-separated frontend origins, e.g. `https://omingle.vercel.app`. Lock this in production. |
| `POW_DIFFICULTY` | `14` | Proof-of-work bits (0–24). Higher = harder for bots, slower connect. |

## Publish — step by step

### 1. Push the project to GitHub
```bash
git init
git add .
git commit -m "Omingle"
git branch -M main
git remote add origin https://github.com/<you>/omingle.git
git push -u origin main
```

### 2. Backend → Render (free Web Service)
1. [render.com](https://render.com) → **New → Web Service** → connect the repo.
2. Settings:
   - **Root Directory**: leave empty (repo root)
   - **Runtime**: Node
   - **Build Command**: `npm install`
   - **Start Command**: `npm start`
   - **Instance Type**: Free
3. Env vars (optional now, do step 5 after Vercel): `ALLOWED_ORIGINS`, `POW_DIFFICULTY=14`.
4. Deploy → copy the URL, e.g. `https://omingle-xxxx.onrender.com`. Test `https://omingle-xxxx.onrender.com/healthz` → `{"ok":true}`.

### 3. Point the frontend at the backend
Edit `public/config.js`:
```js
window.OMINGLE_CONFIG = {
  backendUrl: "https://omingle-xxxx.onrender.com"   // your Render URL, no trailing slash
};
```
Commit and push.

### 4. Frontend → Vercel (free Hobby)
1. [vercel.com/new](https://vercel.com/new) → import the repo.
2. Settings:
   - **Root Directory**: `public`  ← important (`public/vercel.json` is read from here)
   - **Framework Preset**: Other
   - **Build Command**: leave empty (static site, no build)
   - **Output Directory**: leave default
3. Deploy → copy URL, e.g. `https://omingle.vercel.app`.

### 5. Lock CORS on Render
Render → your service → **Environment** → set
`ALLOWED_ORIGINS=https://omingle.vercel.app` (comma-separate preview domains too if needed) → Save (auto-redeploys).

### 6. Custom backend domain?
`public/vercel.json` CSP allows `https://*.onrender.com` / `wss://*.onrender.com`. If you use another backend domain, add it to `script-src` and `connect-src` there, and to `ALLOWED_ORIGINS` on Render.

### Notes on free tiers
- **Render free**: spins down after ~15 min idle; first request afterwards takes ~1 min to wake. The client retries loading + auto-reconnects and shows "Waking the chat server…". WebSockets work; HTTPS/WSS is terminated by Render (no SSL env vars needed). Free instance hours: 750/workspace/month.
- **Vercel Hobby**: static hosting, 100 GB transfer/month; must be non-commercial per Vercel terms.
- **Camera/mic** need a secure context — both `https://*.vercel.app` and `https://*.onrender.com` qualify. Test with two real devices/browsers (WebRTC STUN-only; symmetric-NAT networks may fail video while text still works).

## Security model (short)

- Text: E2E encrypted in the browser; the server holds no keys and logs no message content. Compromising the server yields ciphertext only.
- Video/audio: P2P WebRTC, encrypted in transit, never routed through the server.
- Profile (username, age, bio, gender, interested gender, interests): stored **only on the user's device** in `localStorage`. Sent to the server only as part of a search so it can match and show it to the partner; kept in RAM only.
- No accounts, no database, no admin panel, no chat history.

## Known limits (honest)

- A website cannot stop OS-level screenshots (Win+Shift+S, macOS Cmd+Shift+4, phone camera, another device). The app blocks all in-browser shortcuts/copy/selection/print; nothing can block the OS.
- Proof-of-work + UA gate + rate limits stop scripted bots and floods; a well-funded, browser-driving CAPTCHA-solving bot farm is out of scope for a free, login-less app.
- STUN-only WebRTC: some restrictive networks need a TURN server (not included to stay free).
