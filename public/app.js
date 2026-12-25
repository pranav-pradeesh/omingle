/* ═══════════════════════════════════════════════════════════════
   Omingle client — profile on device, PoW handshake, E2E chat,
   WebRTC video, own-face blur toggle, exam-style screenshot block.
   ═══════════════════════════════════════════════════════════════ */
(() => {
'use strict';

const $ = (id) => document.getElementById(id);
const CFG = window.OMINGLE_CONFIG || {};
const BACKEND = String(CFG.backendUrl || '').replace(/\/+$/, '');
const SUGGESTIONS = ['Music','Travel','Gaming','Fitness','Movies','Books','Tech','Food','Art','Nightlife','Memes','Languages','Sports','Photography','Startups','Fashion'];
const G_LABEL = { man:'Man', woman:'Woman', couple:'Couple', other:'Other' };

/* ───────── state ───────── */
const S = {
  socket: null, phase: 'gate',         // gate | lobby | searching | chat | ended
  profile: null, mode: 'text', section: 'moderated', question: '', spyRole: 'ask',
  interests: [], role: null, peers: [], initiator: false,
  verifiedAt: 0, lastFindAt: 0, wantFind: false, findTimer: null,
  admission: 'pending',                // pending | admitted | waiting | full
  unameStatus: null, userId: '', idRetries: 0,
  rawStream: null, rawVideoTrack: null, pc: null, icePending: [], pendingSignals: [],
  camOn: true, micOn: true, blurPref: false, blurRunning: false, blurRAF: 0, blurTrack: null,
  typingSent: false, typingTimer: 0, typingHideTimer: 0,
  securedTimer: 0, lastShieldToast: 0
};

/* ───────── tiny helpers ───────── */
const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);
const b64enc = (buf) => {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
};
const b64dec = (str) => { const bin = atob(str); const b = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i); return b; };
const pairCtx = (a, b) => `omingle-v1|${[a, b].sort().join('|')}`;
const store = {
  get(k) { try { return JSON.parse(localStorage.getItem(k)); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} }
};

let toastTimer = 0;
function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.classList.remove('hidden');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.add('hidden'), 2600);
}

/* ───────── proof of work (bot gate) ───────── */
function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) { bits += 8; continue; }
    let n = 0; for (let m = 0x80; m && !(byte & m); m >>= 1) n++;
    return bits + n;
  }
  return bits;
}
async function solveChallenge(nonce, difficulty) {
  const target = nonce + ':';
  let x = 0;
  for (;;) {
    const ps = [];
    for (let i = 0; i < 48; i++) ps.push(crypto.subtle.digest('SHA-256', enc(target + (x + i))));
    const hs = await Promise.all(ps);
    for (let i = 0; i < hs.length; i++) if (leadingZeroBits(new Uint8Array(hs[i])) >= difficulty) return x + i;
    x += 48;
    if (x % 960 === 0) await new Promise((r) => setTimeout(r));
  }
}

/* ═══════════════ E2E crypto (per-match ECDH P-256 → HKDF → AES-256-GCM) ═══════════════ */
const Sec = {
  epoch: 0, myId: null, priv: null, pubB64: null, keys: new Map(), peerIds: [], pendingIn: [], ready: false, failed: false, fp: '',

  reset(myId, peerIds) {
    Sec.epoch++; Sec.myId = myId; Sec.priv = null; Sec.pubB64 = null; Sec.keys = new Map();
    Sec.peerIds = peerIds.slice(); Sec.pendingIn = []; Sec.ready = false; Sec.failed = false; Sec.fp = '';
    clearTimeout(S.securedTimer);
    if (peerIds.length) S.securedTimer = setTimeout(() => { if (!Sec.ready) { Sec.failed = true; updateCipher(); } }, 9000);
  },

  async onKey(from, pubB64) {
    if (!Sec.peerIds.includes(from)) return;
    if (!Sec.priv) { Sec.pendingIn.push({ from, pub: pubB64 }); return; }
    await Sec.accept(from, pubB64);
  },

  async accept(from, pubB64) {
    const epoch = Sec.epoch;
    try {
      const pub = await crypto.subtle.importKey('spki', b64dec(pubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, Sec.priv, 256);
      const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
      const key = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: enc('omingle-salt-v1'), info: enc('omingle-key-v1') },
        hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
      );
      if (epoch !== Sec.epoch) return;
      if (!Sec.peerIds.includes(from)) return;
      Sec.keys.set(from, { key, pub: pubB64 });
      await Sec.checkReady();
    } catch (e) { console.warn('Rejected peer key', e); }
  },

  async checkReady() {
    if (Sec.ready || !Sec.peerIds.length || Sec.keys.size < Sec.peerIds.length) { updateCipher(); return; }
    Sec.ready = true;
    try {
      const pubs = [Sec.pubB64, ...Array.from(Sec.keys.values()).map((k) => k.pub)].sort().join('|');
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc(pubs)));
      const hex = Array.from(h.slice(0, 6), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      Sec.fp = hex.replace(/(.{4})/g, '$1-').replace(/-$/, '');
    } catch { Sec.fp = '••••-••••-••••'; }
    clearTimeout(S.securedTimer);
    updateCipher();
  },

  async encryptFor(peerId, obj) {
    const entry = Sec.keys.get(peerId);
    if (!entry) throw new Error('no key');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: enc(pairCtx(Sec.myId, peerId)) },
      entry.key, enc(JSON.stringify(obj))
    ));
    const out = new Uint8Array(12 + ct.length); out.set(iv, 0); out.set(ct, 12);
    return b64enc(out);
  },

  async decryptFrom(peerId, payloadB64) {
    const entry = Sec.keys.get(peerId);
    if (!entry) throw new Error('no key');
    const raw = b64dec(payloadB64);
    if (raw.length < 12 + 16) throw new Error('short');
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: enc(pairCtx(peerId, Sec.myId)) },
      entry.key, raw.slice(12)
    );
    const obj = JSON.parse(dec(new Uint8Array(pt)));
    if (!obj || typeof obj.text !== 'string') throw new Error('bad');
    return obj;
  }
};

function updateCipher() {
  const cipherEl = $('cipher'), input = $('msgInput');
  const ready = Sec.ready && S.phase === 'chat';
  let txt = '🔒 securing…';
  if (ready) txt = '🔒 E2E · ' + Sec.fp;
  else if (Sec.failed && S.phase === 'chat') txt = '⚠ no secure channel';
  cipherEl.textContent = txt;
  cipherEl.classList.toggle('bad', S.phase === 'chat' && !ready);
  if (S.phase === 'chat' && S.role !== 'spy') {
    input.disabled = !ready;
    input.placeholder = ready ? 'Type a message…' : (Sec.failed ? 'Secure channel failed — press Next' : 'Securing channel…');
  }
}

/* ═══════════════ screenshot / copy restriction (exam-style) ═══════════════ */
function shieldToast() {
  const now = Date.now();
  if (now - S.lastShieldToast < 1500) return;
  S.lastShieldToast = now;
  toast('🛡 Screenshots & copying are restricted in chat.');
}
function isShotShortcut(e) {
  const kl = String(e.key || '').toLowerCase();
  const mod = e.ctrlKey || e.metaKey;
  if (kl === 'printscreen' || kl === 'snapshot') return true;
  if (mod && e.shiftKey && ['s', '3', '4', '5', 'p'].includes(kl)) return true;
  if (mod && ['p', 's', 'u'].includes(kl)) return true;
  if (mod && e.shiftKey && ['i', 'j', 'c'].includes(kl)) return true; // devtools
  if (kl === 'f12') return true;
  return false;
}
function initShield() {
  const guard = (e) => {
    if (S.phase !== 'chat') return;
    if (isShotShortcut(e)) { e.preventDefault(); e.stopPropagation(); shieldToast(); }
  };
  document.addEventListener('keydown', guard, true);
  document.addEventListener('keyup', guard, true);
  ['contextmenu', 'copy', 'cut', 'selectstart', 'dragstart'].forEach((type) => {
    document.addEventListener(type, (e) => {
      if (S.phase !== 'chat') return;
      e.preventDefault(); shieldToast();
    }, true);
  });
  window.addEventListener('beforeprint', (e) => { if (S.phase === 'chat') { e.preventDefault(); shieldToast(); } });
}

/* ═══════════════ self face blur (blurs YOUR outgoing camera) ═══════════════ */
async function enableSelfBlur() {
  if (S.blurRunning || !S.rawStream || !S.rawVideoTrack) return;
  if (typeof HTMLCanvasElement.prototype.captureStream !== 'function') { toast('Face blur is not supported in this browser.'); return; }
  const canvas = document.createElement('canvas');
  canvas.width = 480; canvas.height = 360;
  const g = canvas.getContext('2d', { alpha: false });
  const lv = $('localVideo');
  S.blurRunning = true;
  const draw = () => {
    if (!S.blurRunning) return;
    try { g.filter = 'blur(16px) saturate(1.05)'; g.drawImage(lv, -24, -18, canvas.width + 48, canvas.height + 36); } catch {}
    S.blurRAF = requestAnimationFrame(draw);
  };
  draw();
  S.blurStream = canvas.captureStream(24);
  S.blurTrack = S.blurStream.getVideoTracks()[0];
  const swap = async () => {
    const sender = S.pc && S.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
    if (sender) { try { await sender.replaceTrack(S.blurTrack); } catch {} }
  };
  await swap();
  $('localVideo').classList.add('self-blurred');
}
async function disableSelfBlur() {
  if (!S.blurRunning) { $('localVideo').classList.remove('self-blurred'); return; }
  S.blurRunning = false;
  cancelAnimationFrame(S.blurRAF);
  const sender = S.pc && S.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
  if (sender && S.rawVideoTrack) { try { await sender.replaceTrack(S.rawVideoTrack); } catch {} }
  if (S.blurTrack) { try { S.blurTrack.stop(); } catch {} }
  S.blurTrack = null; S.blurStream = null;
  $('localVideo').classList.remove('self-blurred');
}
function stopBlurPipeline() {
  S.blurRunning = false;
  cancelAnimationFrame(S.blurRAF);
  if (S.blurTrack) { try { S.blurTrack.stop(); } catch {} }
  S.blurTrack = null; S.blurStream = null;
  $('localVideo').classList.remove('self-blurred');
}
function syncBlurButton() {
  const b = $('btnBlur');
  b.classList.toggle('on', !!S.blurPref);
  b.textContent = S.blurPref ? '🙈 Face blurred' : '🙈 Blur my face';
  const t = $('blurToggle');
  if (t && t.checked !== !!S.blurPref) t.checked = !!S.blurPref;
}
async function setBlurPref(on) {
  S.blurPref = !!on;
  syncBlurButton(); saveProfile();
  if (S.blurPref) await enableSelfBlur(); else await disableSelfBlur();
}
async function onToggleBlur() { await setBlurPref(!S.blurPref); }

/* ═══════════════ pre-video blur prompt ═══════════════ */
let blurPromptResolve = null;
function askBlurBeforeVideo() {
  return new Promise((resolve) => {
    blurPromptResolve = resolve;
    $('blurCurrent').textContent = S.blurPref
      ? 'Your last choice: face blurred. Pick below to confirm or change it.'
      : 'Your last choice: face visible. Pick below to confirm or change it.';
    $('blurGate').classList.remove('hidden');
    $('blurYes').focus();
  });
}
function answerBlurPrompt(choice) { // true = blur my face, false = show my face, null = cancel
  $('blurGate').classList.add('hidden');
  const r = blurPromptResolve; blurPromptResolve = null;
  if (r) r(choice);
}

/* ═══════════════ WebRTC ═══════════════ */
const ICE = [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun1.l.google.com:19302' }];

function videoOverlay(text) {
  const o = $('videoOverlay');
  if (text === null) { o.classList.add('hidden'); return; }
  o.textContent = text; o.classList.remove('hidden');
}
function rtcCleanup() {
  if (S.pc) {
    try { S.pc.onicecandidate = null; S.pc.ontrack = null; S.pc.onconnectionstatechange = null; S.pc.close(); } catch {}
    S.pc = null;
  }
  S.icePending = []; S.pendingSignals = [];
  $('remoteVideo').srcObject = null;
}
async function rtcSetup(initiator) {
  rtcCleanup();
  if (!S.rawStream) { videoOverlay('No camera stream'); return; }
  $('localVideo').srcObject = S.rawStream;
  const pc = new RTCPeerConnection({ iceServers: ICE });
  S.pc = pc;
  for (const t of S.rawStream.getTracks()) pc.addTrack(t, S.rawStream);
  if (S.blurPref) {
    if (!S.blurRunning) await enableSelfBlur();
    else {
      const vs = pc.getSenders().find((s) => s.track && s.track.kind === 'video');
      if (vs && S.blurTrack) { try { await vs.replaceTrack(S.blurTrack); } catch {} }
      $('localVideo').classList.add('self-blurred');
    }
  }

  pc.onicecandidate = (e) => { if (e.candidate) S.socket.emit('webrtc', { data: { candidate: e.candidate.toJSON() } }); };
  pc.ontrack = (e) => { if (e.streams && e.streams[0]) $('remoteVideo').srcObject = e.streams[0]; };
  pc.onconnectionstatechange = () => {
    if (!S.pc) return;
    if (S.pc.connectionState === 'failed') videoOverlay('Video failed (strict network) — text chat still works');
    if (S.pc.connectionState === 'connected') videoOverlay(null);
  };

  if (initiator) {
    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      S.socket.emit('webrtc', { data: { sdp: pc.localDescription.toJSON() } });
    } catch (e) { console.warn('offer', e); videoOverlay('Video unavailable — text chat still works'); }
  }
  for (const sig of S.pendingSignals.splice(0)) handleSignal(sig);
}
async function handleSignal(data) {
  const pc = S.pc;
  if (!pc) { S.pendingSignals.push(data); return; }
  try {
    if (data.sdp) {
      await pc.setRemoteDescription(data.sdp);
      if (data.sdp.type === 'offer') {
        const ans = await pc.createAnswer();
        await pc.setLocalDescription(ans);
        S.socket.emit('webrtc', { data: { sdp: pc.localDescription.toJSON() } });
      }
      for (const c of S.icePending.splice(0)) await pc.addIceCandidate(c).catch(() => {});
    } else if (data.candidate) {
      if (pc.remoteDescription && pc.remoteDescription.type) await pc.addIceCandidate(data.candidate).catch(() => {});
      else S.icePending.push(data.candidate);
    }
  } catch (e) { console.warn('signal', e); }
}

async function startMedia() {
  if (S.rawStream) return true;
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return false;
  try {
    S.rawStream = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 640 }, height: { ideal: 480 } }, audio: true });
    S.rawVideoTrack = S.rawStream.getVideoTracks()[0];
    S.camOn = true; S.micOn = true;
    return true;
  } catch { return false; }
}
function mediaCleanup() {
  rtcCleanup();
  stopBlurPipeline();
  if (S.rawStream) { for (const t of S.rawStream.getTracks()) { try { t.stop(); } catch {} } }
  S.rawStream = null; S.rawVideoTrack = null;
  $('localVideo').srcObject = null;
}
function syncMediaButtons() {
  const mic = $('btnMic'), cam = $('btnCam');
  mic.classList.toggle('on', S.micOn); mic.classList.toggle('off', !S.micOn);
  cam.classList.toggle('on', S.camOn); cam.classList.toggle('off', !S.camOn);
}
function onToggleMic() {
  if (!S.rawStream || S.mode !== 'video') return;
  S.micOn = !S.micOn;
  for (const t of S.rawStream.getAudioTracks()) t.enabled = S.micOn;
  syncMediaButtons();
}
function onToggleCam() {
  if (!S.rawStream || S.mode !== 'video') return;
  S.camOn = !S.camOn;
  if (S.rawVideoTrack) S.rawVideoTrack.enabled = S.camOn;
  if (S.blurTrack) S.blurTrack.enabled = S.camOn;
  syncMediaButtons();
}

/* ═══════════════ profile (device-only) ═══════════════ */
function loadProfile() {
  const p = store.get('omingle.profile.v1');
  S.profile = p && typeof p === 'object' ? p : null;
  if (S.profile) {
    S.profile.username = S.userId;
    S.mode = ['text', 'video', 'spy'].includes(S.profile.mode) ? S.profile.mode : 'text';
    S.section = S.profile.section === 'unmoderated' ? 'unmoderated' : 'moderated';
    S.interests = Array.isArray(S.profile.interests) ? S.profile.interests.slice(0, 8) : [];
    S.blurPref = !!S.profile.blurFace;
    S.question = S.profile.question || '';
    S.spyRole = S.profile.spyRole === 'discuss' ? 'discuss' : 'ask';
  }
  fillFormFromProfile();
}
function fillFormFromProfile() {
  const p = S.profile || {};
  $('fUsername').value = S.userId;
  $('fAge').value = p.age || '';
  $('fBio').value = p.bio || '';
  $('fGender').value = ['man', 'woman', 'couple', 'other'].includes(p.gender) ? p.gender : '';
  $('fSeeking').value = ['everyone', 'men', 'women', 'couples', 'other'].includes(p.seeking) ? p.seeking : 'everyone';
  $('fQuestion').value = S.question || '';
  renderChips();
  syncModeButtons(); syncSection(); syncBlurButton(); syncSpyRole();
  $('spyBox').classList.toggle('hidden', S.mode !== 'spy');
}
function saveProfile() {
  const p = S.profile || {};
  store.set('omingle.profile.v1', {
    username: S.userId,
    age: p.age, bio: p.bio || '', gender: p.gender || '', seeking: p.seeking || 'everyone',
    interests: S.interests, mode: S.mode, section: S.section, question: S.question, spyRole: S.spyRole, blurFace: S.blurPref
  });
}
function renderChips() {
  const box = $('chips'); box.innerHTML = '';
  for (const it of S.interests) {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.append(document.createTextNode(it));
    const x = document.createElement('button'); x.type = 'button'; x.textContent = '×'; x.title = 'Remove';
    x.onclick = () => { S.interests = S.interests.filter((i) => i !== it); renderChips(); saveProfile(); };
    chip.appendChild(x); box.appendChild(chip);
  }
}
function addInterest(raw) {
  const val = String(raw || '').trim().toLowerCase().slice(0, 24);
  if (!val) return;
  if (S.interests.includes(val)) return;
  if (S.interests.length >= 8) { toast('Max 8 interests'); return; }
  S.interests.push(val); renderChips(); saveProfile();
}
function renderSuggestions() {
  const box = $('suggestions'); box.innerHTML = '';
  for (const s of SUGGESTIONS) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'sugg'; b.textContent = '+ ' + s;
    b.onclick = () => addInterest(s);
    box.appendChild(b);
  }
}
function syncModeButtons() {
  document.querySelectorAll('#modeRow .mode').forEach((b) => b.classList.toggle('active', b.dataset.mode === S.mode));
}
function syncSection() {
  document.querySelectorAll('.sec').forEach((b) => b.classList.toggle('active', b.dataset.sec === S.section));
  $('secNote').textContent = S.section === 'unmoderated'
    ? 'Unmoderated: fewer filters. Rules still apply — 3 reports = instant ban.'
    : 'Moderated: stricter filtering, reports reviewed faster.';
}
function syncSpyRole() {
  const ask = S.spyRole !== 'discuss';
  document.querySelectorAll('#spyRoleRow .spy-role').forEach((b) => {
    b.classList.toggle('active', (b.dataset.spyrole === 'discuss') !== ask);
  });
  $('spyQuestionLabel').classList.toggle('hidden', !ask);
  $('spyRoleNote').textContent = ask
    ? 'You write the question; two strangers discuss it while you silently watch.'
    : 'No question needed — you join another stranger, and the silent spy’s question is revealed when matched.';
}

/* ═══════════════ auto-assigned unique ID (per visit, server-reserved) ═══════════════ */
// 32-char unambiguous alphabet; 8 random chars = 40 bits. Collisions are resolved by
// atomically re-claiming a fresh ID if the server ever reports this one as taken.
const ID_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function newUserId() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let a = '', b = '';
  for (let i = 0; i < 8; i++) {
    const ch = ID_ALPHABET[bytes[i] & 31];
    if (i < 4) a += ch; else b += ch;
  }
  return `Guest-${a}-${b}`;
}
function assignNewUserId() {
  S.userId = newUserId();
  S.unameStatus = null;
  if (S.profile) S.profile.username = S.userId;
  const f = $('fUsername');
  if (f) f.value = S.userId;
}
function renderUsernameStatus(st) {
  const el = $('unameStatus');
  if (!el) return;
  el.className = 'uname-status';
  if (!st) { el.textContent = 'Getting your ID…'; return; }
  if (st.available) {
    el.classList.add('ok');
    el.textContent = '✓ Your ID is active and unique for this visit';
  } else if (st.reason === 'taken') {
    el.classList.add('warn');
    el.textContent = 'Assigning a fresh ID…';
  } else {
    el.classList.add('warn');
    el.textContent = 'Assigning your ID…';
  }
}
function emitUsernameClaim() {
  const sock = S.socket;
  if (!sock || !sock.connected || !S.verifiedAt) return;
  sock.emit('username-claim', { username: S.userId });
}
function cycleUserId() {
  S.idRetries = (S.idRetries || 0) + 1;
  assignNewUserId();
  renderUsernameStatus({ available: false, reason: 'taken' });
  if (S.idRetries <= 8) emitUsernameClaim();
}

/* ═══════════════ admission queue / waiting room ═══════════════ */
function setWaitScreen({ title, text, stats, spinner, retry }) {
  $('waitTitle').textContent = title;
  $('waitText').textContent = text;
  $('waitStats').classList.toggle('hidden', !stats);
  $('waitSpinner').classList.toggle('hidden', !spinner);
  $('waitBtns').classList.toggle('hidden', !retry);
  $('waitGate').classList.remove('hidden');
}
function cancelSearchForWait() {
  if (S.phase !== 'searching') return;
  S.wantFind = false; clearTimeout(S.findTimer); S.findTimer = null;
  $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching';
  S.phase = 'lobby'; showView('lobby');
}
function renderAdmission(info) {
  const status = info && info.status;
  if (status === 'admitted') {
    const wasWaiting = S.admission === 'waiting';
    S.admission = 'admitted';
    $('waitGate').classList.add('hidden');
    $('lobbyErr').textContent = '';
    if (wasWaiting) toast('✅ A slot opened up — you\'re in!');
    if (S.phase === 'searching' && S.wantFind) scheduleFind();
    return;
  }
  if (status === 'waiting') {
    S.admission = 'waiting';
    cancelSearchForWait();
    const pos = Math.max(1, parseInt(info.position, 10) || 1);
    const num = (v) => (v === undefined || v === null || v === '' || Number.isNaN(Number(v)) ? null : Number(v));
    const active = num(info.active), waiting = num(info.waiting), cap = num(info.capacity);
    $('waitId').textContent = S.userId || '—';
    $('waitPos').textContent = '#' + pos;
    $('waitWaiting').textContent = waiting === null ? '–' : String(waiting);
    $('waitActive').textContent = active === null ? '–' : (cap ? `${active}/${cap}` : String(active));
    $('waitFine').textContent = 'Keep this tab open — you\'ll be let in automatically when an active user leaves. Closing the tab gives up your place.';
    setWaitScreen({
      title: 'You\'re in the waiting room',
      text: 'Omingle is full right now. You\'ll be let in the moment someone leaves.',
      stats: true, spinner: true, retry: false,
    });
    return;
  }
  if (status === 'full') {
    S.admission = 'full';
    cancelSearchForWait();
    const active = Number(info.active) || 0;
    const cap = Number(info.capacity) || 0;
    setWaitScreen({
      title: 'Omingle is at capacity',
      text: 'Every active spot and every waiting place is taken right now. Try again in a few seconds.',
      stats: false, spinner: false, retry: true,
    });
    $('waitFine').textContent = cap ? `Active: ${active}/${cap} · Waiting room: full` : 'The waiting room is full right now.';
  }
}

/* ═══════════════ views ═══════════════ */
function showView(name) {
  $('lobby').classList.toggle('hidden', name !== 'lobby');
  $('chat').classList.toggle('hidden', name !== 'chat');
}

/* ═══════════════ chat UI ═══════════════ */
function clearLog() { $('log').innerHTML = ''; }
function addMsg(kind, who, text) {
  const log = $('log');
  const div = document.createElement('div');
  div.className = 'msg ' + kind;
  if (who && kind === 'stranger') {
    const w = document.createElement('span');
    w.className = 'who ' + (who === 'Stranger 1' ? 's1' : who === 'Stranger 2' ? 's2' : '');
    w.textContent = who; div.appendChild(w);
  }
  div.appendChild(document.createTextNode(text));
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
  while (log.children.length > 400) log.removeChild(log.firstChild);
}
function addSys(text) { addMsg('sys', null, text); }
function setStatus(text, live) {
  $('statusText').textContent = text;
  $('statusPill').classList.toggle('live', !!live);
}
function hideTyping() {
  clearTimeout(S.typingHideTimer);
  $('typing').classList.add('hidden');
}
function showTyping(label) {
  $('typing').textContent = `${label} is typing…`;
  $('typing').classList.remove('hidden');
  clearTimeout(S.typingHideTimer);
  S.typingHideTimer = setTimeout(() => $('typing').classList.add('hidden'), 3500);
}
function resetPartner() {
  $('partnerInfo').classList.add('hidden');
  $('pName').textContent = ''; $('pMeta').textContent = ''; $('pShared').innerHTML = '';
}
function fillPartner(p) {
  if (!p || !p.username) { resetPartner(); return; }
  $('pName').textContent = `${p.username}, ${p.age}`;
  $('pMeta').textContent = '· ' + (G_LABEL[p.gender] || 'Stranger') + (p.bio ? ' — ' + p.bio : '');
  const sh = $('pShared'); sh.innerHTML = '';
  for (const i of (p.shared || [])) {
    const c = document.createElement('span'); c.className = 's-chip'; c.textContent = '✦ ' + i; sh.appendChild(c);
  }
  $('partnerInfo').classList.remove('hidden');
}
function closeEnded() { $('chatOverlay').classList.add('hidden'); }

function enterSearch() {
  S.phase = 'searching';
  S.role = null;
  showView('chat'); closeEnded(); clearLog(); hideTyping(); resetPartner();
  Sec.reset(S.socket ? S.socket.id : '', []);
  updateCipher();
  $('composer').classList.add('hidden');
  $('spyWatch').classList.add('hidden');
  $('spyBanner').classList.add('hidden');
  rtcCleanup();
  const vp = $('videoPane'), stage = $('stage');
  if (S.mode === 'video') {
    vp.classList.remove('hidden'); stage.classList.add('video-mode');
    $('localVideo').srcObject = S.rawStream;
    if (S.blurPref && S.rawStream) enableSelfBlur(); // blur preview/outgoing track before match too
    videoOverlay('Finding a stranger…');
  } else {
    vp.classList.add('hidden'); stage.classList.remove('video-mode');
  }
  setStatus('Finding a stranger…', false);
}

function onMatched(m) {
  clearTimeout(S.findTimer); S.findTimer = null; S.wantFind = false;
  S.phase = 'chat'; S.mode = m.mode; S.role = m.role || 'discussant'; S.initiator = !!m.initiator;
  S.peers = Array.isArray(m.peers) ? m.peers : [];
  closeEnded(); clearLog(); hideTyping();

  const vp = $('videoPane'), stage = $('stage');
  const isVideo = m.mode === 'video';
  vp.classList.toggle('hidden', !isVideo); stage.classList.toggle('video-mode', isVideo);
  $('btnMic').classList.toggle('hidden', !isVideo);
  $('btnCam').classList.toggle('hidden', !isVideo);
  $('btnBlur').classList.toggle('hidden', !isVideo);
  $('btnReport').classList.remove('hidden');

  // partner card
  if (m.partner && m.partner.username) fillPartner(m.partner); else resetPartner();

  // spy UI
  const banner = $('spyBanner'), watch = $('spyWatch'), composer = $('composer');
  banner.classList.add('hidden'); watch.classList.add('hidden'); composer.classList.remove('hidden');
  if (m.mode === 'spy') {
    banner.textContent = S.role === 'spy'
      ? `🕵️ Your question: “${m.question || ''}” — two strangers are about to discuss it.`
      : `🕵️ A silent spy is watching. Question: “${m.question || ''}”`;
    banner.classList.remove('hidden');
    if (S.role === 'spy') { composer.classList.add('hidden'); watch.classList.remove('hidden'); }
  }

  setStatus(S.role === 'spy' ? 'Watching 2 strangers' : 'Connected', true);
  syncMediaButtons();

  if (isVideo) {
    videoOverlay('Connecting video…');
    rtcSetup(!!m.initiator);
  }
  startCrypto();
}

async function startCrypto() {
  const myId = S.socket.id;
  const peerIds = S.peers.map((p) => p.id);
  Sec.reset(myId, peerIds);
  updateCipher();
  if (!peerIds.length) return;
  try {
    const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    Sec.priv = kp.privateKey;
    Sec.pubB64 = b64enc(new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey)));
    const queued = Sec.pendingIn.splice(0);
    S.socket.emit('enc-key', { key: Sec.pubB64 });
    for (const q of queued) await Sec.accept(q.from, q.pub);
  } catch (e) { console.warn('crypto init', e); Sec.failed = true; updateCipher(); }
}

function displayName(fromLabel) {
  if (S.mode === 'spy') return fromLabel || 'Stranger';
  return 'Stranger';
}

/* ═══════════════ socket wiring ═══════════════ */
function loadSocketIO(retries = 0) {
  return new Promise((resolve, reject) => {
    if (window.io) return resolve();
    const s = document.createElement('script');
    s.src = BACKEND + '/socket.io/socket.io.js';
    s.onload = () => {
      if (window.io) return resolve();
      if (retries < 15) setTimeout(() => loadSocketIO(retries + 1).then(resolve, reject), 3000);
      else reject(new Error('Chat server not ready'));
    };
    s.onerror = () => {
      s.remove();
      if (retries < 15) { if (retries === 0) toast('Waking the chat server…'); setTimeout(() => loadSocketIO(retries + 1).then(resolve, reject), 4000); }
      else reject(new Error('Cannot reach the chat server'));
    };
    document.head.appendChild(s);
  });
}

function scheduleFind() {
  if (!S.wantFind || S.findTimer) return;
  const sock = S.socket;
  if (!sock || !sock.connected || !S.verifiedAt) return;
  const now = Date.now();
  const wait = Math.max(0, S.verifiedAt + 1700 - now, (S.lastFindAt || 0) + 1000 - now);
  S.findTimer = setTimeout(() => {
    S.findTimer = null;
    if (!S.wantFind || S.phase !== 'searching' || S.admission !== 'admitted' || !sock.connected || !S.profile) return;
    S.lastFindAt = Date.now();
    const p = S.profile;
    sock.emit('find', {
      username: S.userId, age: p.age, bio: p.bio, gender: p.gender, seeking: p.seeking,
      interests: p.interests || S.interests, mode: S.mode, section: S.section,
      question: S.mode === 'spy' && S.spyRole !== 'discuss' ? S.question : undefined
    });
  }, wait);
}
function requestFind() {
  if (S.admission !== 'admitted') return;
  S.wantFind = true; enterSearch(); scheduleFind();
}

function goLobby() {
  S.wantFind = false; clearTimeout(S.findTimer); S.findTimer = null;
  S.phase = 'lobby'; S.role = null;
  closeEnded(); mediaCleanup(); Sec.reset('', []);
  $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching';
  showView('lobby');
}
function endChat(title, text) {
  S.wantFind = false; S.phase = 'ended'; S.role = null;
  Sec.reset('', []); rtcCleanup(); hideTyping();
  $('ovTitle').textContent = title; $('ovText').textContent = text;
  $('chatOverlay').classList.remove('hidden');
}

function showBan(until) {
  S.wantFind = false; S.phase = 'banned';
  mediaCleanup(); showView('lobby'); $('lobby').classList.add('hidden');
  const gate = $('banGate'); gate.classList.remove('hidden');
  const tick = () => {
    const left = Math.max(0, (until || 0) - Date.now());
    if (left <= 0) { $('banCount').textContent = 'Ban expired — reload the page to try again.'; return; }
    const m = Math.floor(left / 60000), s = Math.floor((left % 60000) / 1000);
    $('banCount').textContent = `Try again in ${m}:${String(s).padStart(2, '0')}`;
    setTimeout(tick, 1000);
  };
  tick();
}

function bindSocket(sock) {
  sock.on('challenge', async ({ nonce, difficulty }) => {
    try { const x = await solveChallenge(nonce, difficulty); sock.emit('hello', { nonce, x }); }
    catch (e) { console.warn('pow', e); }
  });

  sock.on('hello-ok', () => {
    S.verifiedAt = Date.now();
    emitUsernameClaim();
    if (S.phase === 'searching' && S.wantFind) scheduleFind();
    if (S.pendingAfterReconnect && S.phase === 'chat') {
      S.pendingAfterReconnect = false;
      endChat('Connection lost', 'You were disconnected from the chat. Jump back in?');
    }
  });

  sock.on('admission', (info) => { if (info && typeof info === 'object') renderAdmission(info); });

  sock.on('username-status', (st) => {
    if (!st || typeof st !== 'object') return;
    S.unameStatus = st;
    if (st.available) { S.idRetries = 0; renderUsernameStatus(st); return; }
    if (st.reason === 'taken') { cycleUserId(); return; } // auto-fix collision with a fresh ID
    renderUsernameStatus(st);
  });

  sock.on('matched', onMatched);
  sock.on('searching', () => {
    if (S.phase === 'lobby' || S.phase === 'banned') return;
    clearTimeout(S.findTimer); S.findTimer = null;
    S.wantFind = true; // server already queued us; re-find after a reconnect
    enterSearch();
  });

  sock.on('enc-key', ({ from, key }) => { Sec.onKey(from, key); });

  sock.on('message', async ({ from, fromLabel, data }) => {
    if (S.phase !== 'chat') return;
    try {
      const obj = await Sec.decryptFrom(from, data);
      addMsg('stranger', displayName(fromLabel), obj.text);
    } catch { addSys('⚠ A message arrived that could not be verified.'); }
  });

  sock.on('typing', ({ typing, fromLabel }) => {
    if (S.phase !== 'chat') return;
    if (typing) showTyping(displayName(fromLabel)); else hideTyping();
  });

  sock.on('webrtc', ({ data }) => { if (S.mode === 'video' && S.phase === 'chat') handleSignal(data); });

  sock.on('stranger-left', () => {
    if (S.phase !== 'chat') return;
    endChat('Stranger has disconnected', 'They left the chat. You can jump right back in or change your preferences.');
  });

  sock.on('stopped', () => { if (S.phase !== 'lobby') goLobby(); });

  sock.on('report-ack', () => { toast('Report sent. Thank you — you have been disconnected from them.'); S.wantFind = false; goLobby(); });

  sock.on('banned', ({ until }) => { showBan(until); });

  sock.on('rate-limit', () => toast('Slow down — you are sending messages too fast.'));

  sock.on('error-msg', ({ message, code } = {}) => {
    if (S.phase === 'lobby' || S.phase === 'searching') $('lobbyErr').textContent = message || '';
    toast(message || 'Something went wrong.');
    if (S.phase === 'searching') { S.wantFind = false; clearTimeout(S.findTimer); S.findTimer = null; $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching'; showView('lobby'); S.phase = 'lobby'; }
  });

  sock.on('disconnect', (reason) => {
    S.verifiedAt = 0;
    if (S.admission === 'waiting' && !$('waitGate').classList.contains('hidden') && reason !== 'io server disconnect') {
      $('waitText').textContent = 'Connection lost — reconnecting…';
    }
    if (S.phase === 'chat') {
      S.pendingAfterReconnect = true;
      setStatus('Connection lost — reconnecting…', false);
    } else if (S.phase === 'searching') {
      setStatus('Reconnecting…', false);
    }
  });
  sock.on('connect', () => {
    if (S.phase === 'searching' && S.wantFind) scheduleFind();
  });
  sock.on('connect_error', () => {
    if (S.phase === 'searching') setStatus('Waking chat server…', false);
    if (S.admission === 'pending' && !$('waitGate').classList.contains('hidden')) {
      $('waitText').textContent = 'Connection lost — retrying…';
    }
  });
}

async function bootSocket() {
  try { await loadSocketIO(); }
  catch (e) { toast(e.message || 'Cannot reach the chat server'); setTimeout(bootSocket, 6000); return; }
  S.socket = io(BACKEND || undefined, {
    // WebSocket-only matches the server: no polling / sticky sessions needed.
    transports: ['websocket'], upgrade: false,
    reconnection: true, reconnectionAttempts: Infinity,
    reconnectionDelay: 800, reconnectionDelayMax: 6000, timeout: 20000
  });
  bindSocket(S.socket);
}

/* ═══════════════ lobby interactions ═══════════════ */
function onStart() {
  $('lobbyErr').textContent = '';
  if (S.admission !== 'admitted') {
    $('lobbyErr').textContent = S.admission === 'full'
      ? 'Omingle is at capacity right now — try again shortly.'
      : S.admission === 'waiting'
        ? 'You\'re still in the waiting room — you\'ll be let in automatically when someone leaves.'
        : 'Still connecting you to Omingle — try again in a moment.';
    return;
  }
  const username = S.userId;
  const age = parseInt($('fAge').value, 10);
  const bio = $('fBio').value.trim().slice(0, 160);
  const gender = $('fGender').value;
  const seeking = $('fSeeking').value || 'everyone';
  S.question = $('fQuestion').value.trim().slice(0, 300);
  const spyAsker = S.mode === 'spy' && S.spyRole !== 'discuss';

  if (!username) { $('lobbyErr').textContent = 'Your chat ID is missing — reload the page to get a new one.'; return; }
  if (!Number.isInteger(age) || age < 18 || age > 120) { $('lobbyErr').textContent = 'You must be 18–120 years old to enter.'; return; }
  if (!gender) { $('lobbyErr').textContent = 'Select who you are (Man / Woman / Couple / Other).'; return; }
  if (!$('fConsent').checked) { $('lobbyErr').textContent = 'Please confirm you are 18+ and agree to the rules.'; return; }
  if (spyAsker && S.question.length < 5) { $('lobbyErr').textContent = 'Write a question (at least 5 characters) for the two strangers to discuss — or switch to “Join as discussant”.'; return; }

  S.profile = { username, age, bio, gender, seeking, interests: S.interests, mode: S.mode, section: S.section, question: S.question, spyRole: S.spyRole, blurFace: S.blurPref };
  saveProfile();

  $('btnStart').disabled = true; $('btnStart').textContent = 'Starting…';

  const go = async () => {
    if (S.mode === 'video') {
      // Always ask before entering video chat whether they want their face blurred.
      const blurChoice = await askBlurBeforeVideo();
      if (blurChoice === null) {
        $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching'; return;
      }
      if (S.admission !== 'admitted') {
        $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching'; return;
      }
      await setBlurPref(blurChoice);
      const ok = await startMedia();
      if (!ok) { $('btnStart').disabled = false; $('btnStart').textContent = 'Start searching'; $('lobbyErr').textContent = 'Camera & microphone access is required for video chat. Allow it, or pick Text chat.'; return; }
    }
    requestFind();
  };
  go();
}

function initUI() {
  // age gate
  const ageOk = store.get('omingle.ageOk') === true;
  if (ageOk) $('ageGate').classList.add('hidden');
  $('ageYes').onclick = () => { store.set('omingle.ageOk', true); $('ageGate').classList.add('hidden'); };
  $('ageNo').onclick = () => {
    $('ageGate').innerHTML = '<div class="gate-card"><h1>Come back when you\'re 18.</h1><p>Omingle is for adults only. You must be at least 18 years old to enter.</p></div>';
  };

  // mode buttons
  document.querySelectorAll('#modeRow .mode').forEach((b) => {
    b.onclick = () => { S.mode = b.dataset.mode; modeChanged(); saveProfile(); };
  });
  $('fQuestion').oninput = () => { S.question = $('fQuestion').value.slice(0, 300); };
  function modeChanged() {
    syncModeButtons();
    $('spyBox').classList.toggle('hidden', S.mode !== 'spy');
    syncSpyRole();
  }

  // spy role: ask a question & watch, or join as one of the two discussants
  document.querySelectorAll('#spyRoleRow .spy-role').forEach((b) => {
    b.onclick = () => {
      S.spyRole = b.dataset.spyrole === 'discuss' ? 'discuss' : 'ask';
      syncSpyRole(); saveProfile();
      $('lobbyErr').textContent = '';
    };
  });

  // section
  document.querySelectorAll('.sec').forEach((b) => {
    b.onclick = () => { S.section = b.dataset.sec; syncSection(); saveProfile(); };
  });

  // interests
  $('fInterest').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); addInterest($('fInterest').value.replace(/,/g, '')); $('fInterest').value = ''; }
  });
  renderSuggestions();
  $('btnStart').onclick = onStart;

  // pre-video blur prompt
  $('blurYes').onclick = () => answerBlurPrompt(true);
  $('blurNo').onclick = () => answerBlurPrompt(false);
  $('blurCancel').onclick = () => answerBlurPrompt(null);
  $('blurGate').addEventListener('click', (e) => { if (e.target === $('blurGate')) answerBlurPrompt(null); });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$('blurGate').classList.contains('hidden')) answerBlurPrompt(null);
  });
  // blur toggle overlaid on the video section (kept in sync with the header button)
  $('blurToggle').addEventListener('change', () => { setBlurPref($('blurToggle').checked); });

  // waiting room: retry after being rejected because the queue was full
  $('btnWaitRetry').onclick = () => {
    if (!S.socket) return;
    S.admission = 'pending';
    $('waitId').textContent = S.userId || '—';
    $('waitFine').textContent = 'Checking for an open spot…';
    setWaitScreen({ title: 'Rejoining the queue…', text: 'Checking for an open spot.', stats: false, spinner: true, retry: false });
    if (!S.socket.connected) S.socket.connect();
  };

  // chat controls
  $('btnNext').onclick = () => {
    if (S.phase === 'chat' && S.socket) { S.socket.emit('next'); }
    else if (S.phase === 'ended' && S.socket) { requestFind(); }
  };
  $('btnStop').onclick = () => {
    if (S.socket) {
      if (S.phase === 'chat') S.socket.emit('stop');
      else if (S.phase === 'searching') S.socket.emit('cancel-find'); // leave the queue (keeps our active slot)
    }
    goLobby();
  };
  $('btnBack').onclick = () => { if (S.phase === 'chat' && S.socket) S.socket.emit('stop'); goLobby(); };
  $('btnAgain').onclick = () => { closeEnded(); requestFind(); };
  $('btnMic').onclick = onToggleMic;
  $('btnCam').onclick = onToggleCam;
  $('btnBlur').onclick = onToggleBlur;

  $('btnReport').onclick = () => {
    if (S.phase !== 'chat' || !S.socket) return;
    if (S.mode === 'spy') {
      if (S.role === 'spy') {
        const which = window.prompt('Report which stranger? Type 1 or 2.');
        if (which === '1' || which === '2') S.socket.emit('report', { label: 'Stranger ' + which });
      } else {
        const other = S.peers.find((p) => p.label !== 'Someone is watching');
        if (other) S.socket.emit('report', { label: other.label });
      }
    } else S.socket.emit('report', {});
  };

  // composer
  const input = $('msgInput');
  input.addEventListener('input', () => {
    if (S.phase !== 'chat' || S.role === 'spy' || !Sec.ready || !S.socket) return;
    if (!S.typingSent) { S.typingSent = true; S.socket.emit('typing', { typing: true }); }
    clearTimeout(S.typingTimer);
    S.typingTimer = setTimeout(stopTyping, 1300);
  });
  function stopTyping() {
    clearTimeout(S.typingTimer);
    if (S.typingSent && S.socket) { S.typingSent = false; S.socket.emit('typing', { typing: false }); }
  }
  S.stopTyping = stopTyping;

  $('composer').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (S.phase !== 'chat' || S.role === 'spy' || !Sec.ready || Sec.failed) return;
    const text = input.value.trim().slice(0, 1500);
    if (!text) return;
    input.value = ''; stopTyping();
    try {
      const obj = { text, ts: Date.now() };
      const recipients = {};
      for (const p of S.peers) recipients[p.id] = await Sec.encryptFor(p.id, obj);
      if (S.phase !== 'chat' || !S.socket) return;
      S.socket.emit('message', { recipients });
      addMsg('mine', null, text);
    } catch (err) { console.warn(err); toast('Message could not be encrypted — not sent.'); }
  });

  // remote video readiness
  $('remoteVideo').addEventListener('playing', () => { if (S.mode === 'video') videoOverlay(null); });

  window.addEventListener('pagehide', () => { if (S.rawStream) for (const t of S.rawStream.getTracks()) t.stop(); });

  initShield();
  assignNewUserId();
  renderUsernameStatus(null);
  loadProfile();
  $('fUsername').value = S.userId;
}

/* ═══════════════ boot ═══════════════ */
initUI();
showView('lobby');
bootSocket();

})();
