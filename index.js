import { DurableObject } from "cloudflare:workers";

const FALLBACK_MS = 3000;   // wait this long for the same area before falling back
const TYPING_MS = 1500;     // server-side typing throttle
const MAX_LEN = 300;
const AREAS = ["sitakund", "bangladesh"];
const UID_RE = /^[A-Za-z0-9-]{8,64}$/;
const ROOM_RE = /^\/room\/([0-9a-f-]{36})$/;
// blocks phone numbers, IDs and links (same idea as the page)
const BLOCKED_RE = /(\+?88\s?0?1\d{9})|(\b\d{7,}\b)|@|https?:|www\.|\.com|\.bd\b|wa\.me|t\.me|facebook|instagram|snapchat|telegram|whatsapp/i;

const BOT_SYSTEM =
  "You are a friendly, natural Bengali/Banglish stranger in a casual chat app. Keep replies short, warm, conversational, and under 2 sentences.";

function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*", ...extra },
  });
}

const enc = new TextEncoder();
const SESSION_MS = 6 * 60 * 60 * 1000;   // a visitor session lasts 6 hours
const DEFAULT_ORIGIN = "https://stk-strangers.github.io";

function allowedOrigin(env) {
  return env.ALLOWED_ORIGIN || DEFAULT_ORIGIN;
}
function originOk(request, env) {
  return request.headers.get("Origin") === allowedOrigin(env);
}
function corsHeaders(request, env) {
  return {
    "access-control-allow-origin": allowedOrigin(env),
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "vary": "Origin",
  };
}
function b64uEncode(bytes) {
  let bin = "";
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64uDecode(str) {
  let b = str.replace(/-/g, "+").replace(/_/g, "/");
  while (b.length % 4) b += "=";
  const bin = atob(b);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function makeToken(uid, secret) {
  const exp = Date.now() + SESSION_MS;
  const body = uid + "." + exp;
  const sig = b64uEncode(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(body)));
  return { token: body + "." + sig, exp };
}
async function readToken(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [uid, exp, sig] = parts;
  if (!UID_RE.test(uid) || Date.now() > Number(exp)) return null;
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), b64uDecode(sig), enc.encode(uid + "." + exp));
    return ok ? uid : null;
  } catch (e) {
    return null;
  }
}
// Cloudflare Turnstile: the captcha token is checked on the server
async function turnstileOk(env, captcha, ip) {
  if (!env.TURNSTILE_SECRET) return true;          // not set yet: captcha check is skipped
  if (!captcha) return false;
  const f = new FormData();
  f.append("secret", env.TURNSTILE_SECRET);
  f.append("response", captcha);
  if (ip) f.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: f });
  const j = await r.json();
  return !!j.success;
}

function matchmaker(env) {
  return env.MATCHMAKER.get(env.MATCHMAKER.idFromName("global"));
}

async function handleBot(request, env) {
  const headers = { "content-type": "application/json", ...corsHeaders(request, env) };
  try {
    if (!originOk(request, env)) {
      return new Response(JSON.stringify({ error: "forbidden" }), { status: 403, headers });
    }
    if (!env.AI || typeof env.AI.run !== "function") {
      return new Response(JSON.stringify({ error: "ai_binding_missing" }), { status: 500, headers });
    }

    const body = await request.json();
    const tokenOk = typeof body?.token === "string" && body.token.length >= 20 && (await readToken(body.token, env.SESSION_SECRET));
    if (!tokenOk) {
      return new Response(JSON.stringify({ error: "auth" }), { status: 401, headers });
    }

    const rawMsgs = Array.isArray(body.messages) ? body.messages : [];
    let msgs = rawMsgs
      .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
      .slice(-12)
      .map((m) => ({ role: m.role, content: m.content.slice(0, MAX_LEN) }));

    while (msgs.length && msgs[0].role !== "user") msgs.shift();
    if (!msgs.length) {
      return new Response(JSON.stringify({ error: "empty_messages" }), { status: 400, headers });
    }

    const out = await env.AI.run("@cf/google/gemma-4-26b-a4b-it", {
      messages: [{ role: "system", content: BOT_SYSTEM }, ...msgs],
      max_tokens: 200,
    });

    const raw =
      (out && out.response) ||
      (out && out.result && out.result.response) ||
      (out && out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content) ||
      "";

    const reply = String(raw)
      .replace(/<think>[\s\S]*?<\/think>/g, "")
      .trim()
      .slice(0, MAX_LEN);

    if (!reply) {
      return new Response(JSON.stringify({ error: "empty", detail: "no_text_from_ai" }), { status: 502, headers });
    }

    return new Response(JSON.stringify({ reply }), { status: 200, headers });
  } catch (e) {
    return new Response(JSON.stringify({ error: "ai_fail", detail: String(e) }), { status: 500, headers });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    if (url.pathname === "/health") return new Response("ok");
    if (url.pathname === "/bot" && request.method === "POST") return handleBot(request, env);

    if (url.pathname === "/ping" && request.method === "POST") {
      if (!originOk(request, env)) return new Response("forbidden", { status: 403 });
      let body = {};
      try { body = await request.json(); } catch (e) {}
      if (typeof body.id !== "string" || !UID_RE.test(body.id)) return json({ error: "bad id" }, 400, corsHeaders(request, env));
      const region = body.region === "sitakund" ? "sitakund" : "bangladesh";
      await matchmaker(env).fetch(new Request("https://mm/ping", { method: "POST", body: JSON.stringify({ id: body.id, region, leave: body.leave === true }) }));
      return json({ ok: true }, 200, corsHeaders(request, env));
    }
    if (url.pathname === "/stats") return matchmaker(env).fetch("https://mm/stats");

    if (url.pathname === "/session" && request.method === "POST") {
      if (!originOk(request, env)) return new Response("forbidden", { status: 403 });
      if (!env.SESSION_SECRET) return new Response("server not configured", { status: 500 });
      let body = {};
      try { body = await request.json(); } catch (e) {}
      if (!(await turnstileOk(env, body.captcha, request.headers.get("CF-Connecting-IP")))) {
        return json({ error: "captcha" }, 403, corsHeaders(request, env));
      }
      const uid = crypto.randomUUID();
      const { token, exp } = await makeToken(uid, env.SESSION_SECRET);
      return json({ uid, token, exp }, 200, corsHeaders(request, env));
    }

    if (url.pathname === "/ws" || ROOM_RE.test(url.pathname)) {
      if (request.headers.get("Upgrade") !== "websocket") return new Response("expected websocket", { status: 426 });
      if (!originOk(request, env)) return new Response("forbidden", { status: 403 });
      const uid = await readToken(url.searchParams.get("token"), env.SESSION_SECRET);
      if (!uid) return new Response("unauthorized", { status: 401 });
      url.searchParams.delete("token");
      url.searchParams.set("uid", uid);
      if (url.pathname === "/ws") return matchmaker(env).fetch(new Request(url, request));
      const m = url.pathname.match(ROOM_RE);
      return env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(m[1])).fetch(new Request(url, request));
    }

    return new Response("not found", { status: 404 });
  },
};

// ============================================================
// Matchmaker: one global instance. Every queue change runs one
// at a time (run()), so two people can never be paired twice.
// ============================================================
export class Matchmaker extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.queue = [];     // [{ uid, area, since, fb }]
    this.active = {};    // uid -> { roomId, matchArea }
    this.presence = new Map();   // visitor id -> { region, at }  (heartbeats from open pages)
    this.chain = Promise.resolve();
    ctx.blockConcurrencyWhile(async () => {
      this.queue = (await ctx.storage.get("queue")) || [];
      this.active = (await ctx.storage.get("active")) || {};
    });
  }

  run(fn) {
    const p = this.chain.then(fn);
    this.chain = p.catch(() => {});
    return p;
  }

  sockets(uid) {
    return this.ctx.getWebSockets("uid:" + uid);
  }

  send(uid, obj) {
    for (const ws of this.sockets(uid)) {
      try { ws.send(JSON.stringify(obj)); } catch (e) {}
    }
  }

  stats() {
    const now = Date.now();
    let total = 0;
    let sitakund = 0;
    for (const [id, v] of this.presence) {
      if (now - v.at > 45000) { this.presence.delete(id); continue; }   // gone after 45 s without a heartbeat
      total++;
      if (v.region === "sitakund") sitakund++;
    }
    return { total, sitakund };
  }

  async save() {
    await this.ctx.storage.put({ queue: this.queue, active: this.active });
  }

  async scheduleAlarm() {
    const pending = this.queue.filter(e => !e.fb);
    if (pending.length === 0) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    const first = Math.min(...pending.map(e => e.since));
    await this.ctx.storage.setAlarm(first + FALLBACK_MS);
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (request.headers.get("Upgrade") === "websocket") {
      const uid = url.searchParams.get("uid");
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server, ["uid:" + uid]);
      server.serializeAttachment({ uid, area: null });
      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname === "/stats") return json(this.stats());
    if (request.method === "POST" && url.pathname === "/ping") {
      const { id, region, leave } = await request.json();
      if (leave) { this.presence.delete(id); return json({ ok: true }); }   // page closed or refreshed
      this.presence.set(id, { region, at: Date.now() });
      return json({ ok: true });
    }

    if (request.method === "POST" && url.pathname === "/release") {
      const { uid } = await request.json();
      await this.run(async () => {
        delete this.active[uid];
        await this.save();
      });
      return json({ ok: true });
    }

    if (request.method === "POST" && url.pathname === "/requeue") {
      const { uid, area } = await request.json();
      await this.run(() => this.join(uid, AREAS.includes(area) ? area : "bangladesh"));
      return json({ ok: true });
    }

    return new Response("not found", { status: 404 });
  }

  async webSocketMessage(ws, message) {
    let msg;
    try { msg = JSON.parse(message); } catch (e) { return; }
    const att = ws.deserializeAttachment() || {};
    if (!att.uid) return;

    await this.run(async () => {
      if (msg.t === "join") {
        const area = AREAS.includes(msg.area) ? msg.area : "bangladesh";
        ws.serializeAttachment({ uid: att.uid, area });
        await this.join(att.uid, area);
      } else if (msg.t === "cancel") {
        ws.serializeAttachment({ uid: att.uid, area: null });
        await this.removeFromQueue(att.uid);
      } else if (msg.t === "stats") {
        ws.send(JSON.stringify(this.stats()));
      }
    });
  }

  async webSocketClose(ws) {
    const att = ws.deserializeAttachment() || {};
    if (!att.uid) return;
    await this.run(async () => {
      const others = this.sockets(att.uid).filter(s => s !== ws);
      if (others.length === 0) await this.removeFromQueue(att.uid);
    });
  }

  async join(uid, area) {
    // already in a room: just tell the client where it is
    if (this.active[uid]) {
      this.send(uid, { t: "matched", roomId: this.active[uid].roomId, matchArea: this.active[uid].matchArea });
      return;
    }
    // remove any old entry for this person first
    this.queue = this.queue.filter(e => e.uid !== uid);

    const mate = this.queue.find(e => e.area === area);
    if (mate) {
      await this.pair({ uid, area, since: Date.now(), fb: false }, mate);
      return;
    }

    this.queue.push({ uid, area, since: Date.now(), fb: false });
    await this.save();
    this.send(uid, { t: "waiting", area });
    await this.scheduleAlarm();
  }

  async pair(a, b) {
    // remove both from the queue before anything else (no double pairing)
    this.queue = this.queue.filter(e => e.uid !== a.uid && e.uid !== b.uid);

    const roomId = crypto.randomUUID();
    const matchArea = a.area === "sitakund" && b.area === "sitakund" ? "sitakund" : "bangladesh";

    const stub = this.env.CHAT_ROOM.get(this.env.CHAT_ROOM.idFromName(roomId));
    const res = await stub.fetch("https://room/init", {
      method: "POST",
      body: JSON.stringify({ roomId, members: [a.uid, b.uid], matchArea }),
    });
    if (!res.ok) {
      // room could not be created: put both back so nobody is lost
      this.queue.push({ ...a, since: Date.now() }, { ...b, since: Date.now() });
      await this.save();
      await this.scheduleAlarm();
      return;
    }

    this.active[a.uid] = { roomId, matchArea };
    this.active[b.uid] = { roomId, matchArea };
    await this.save();
    this.send(a.uid, { t: "matched", roomId, matchArea });
    this.send(b.uid, { t: "matched", roomId, matchArea });
    await this.scheduleAlarm();
  }

  async removeFromQueue(uid) {
    this.queue = this.queue.filter(e => e.uid !== uid);
    await this.save();
    await this.scheduleAlarm();
  }

  async alarm() {
    await this.run(async () => {
      const now = Date.now();
      for (const e of [...this.queue]) {
        if (!this.queue.includes(e) || e.fb || now - e.since < FALLBACK_MS) continue;
        const other = e.area === "sitakund" ? "bangladesh" : "sitakund";
        const mate = this.queue.find(x => x !== e && x.area === other);
        if (mate) {
          await this.pair(e, mate);
          continue;
        }
        // nobody in the other area either: move to the other pool and tell the client
        e.area = other;
        e.fb = true;
        e.since = now;
        this.send(e.uid, { t: "fallback", area: other });
      }
      await this.save();
      await this.scheduleAlarm();
    });
  }
}

// ============================================================
// ChatRoom: one Durable Object per pair. Holds messages in memory
// storage, relays them, tracks seen/delivered, and cleans up on
// skip / leave / disconnect.
// ============================================================
export class ChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.meta = null;          // { roomId, members, matchArea, ended }
    this.messages = [];        // [{ id, from, text, reply, delivered, seen }]
    this.seq = 0;
    this.lastTyping = new Map();
    this.msgTimes = new Map();
    this.chain = Promise.resolve();
    ctx.blockConcurrencyWhile(async () => {
      this.meta = (await ctx.storage.get("meta")) || null;
      this.messages = (await ctx.storage.get("messages")) || [];
      this.seq = (await ctx.storage.get("seq")) || 0;
    });
  }

  run(fn) {
    const p = this.chain.then(fn);
    this.chain = p.catch(() => {});
    return p;
  }

  sockets(uid) {
    return this.ctx.getWebSockets("uid:" + uid);
  }

  sendTo(uid, obj) {
    for (const ws of this.sockets(uid)) {
      try { ws.send(JSON.stringify(obj)); } catch (e) {}
    }
  }

  other(uid) {
    return this.meta.members.find(m => m !== uid);
  }

  async save() {
    await this.ctx.storage.put({ meta: this.meta, messages: this.messages, seq: this.seq });
  }

  mm() {
    return this.env.MATCHMAKER.get(this.env.MATCHMAKER.idFromName("global"));
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/init" && request.method === "POST") {
      const b = await request.json();
      await this.run(async () => {
        if (!this.meta) {
          this.meta = { roomId: b.roomId, members: b.members, matchArea: b.matchArea, ended: false };
          await this.save();
        }
      });
      return json({ ok: true });
    }

    if (request.headers.get("Upgrade") === "websocket") {
      const uid = url.searchParams.get("uid");
      if (!this.meta || this.meta.ended || !this.meta.members.includes(uid)) {
        return new Response("room not found", { status: 404 });
      }
      // one socket per person: an old tab gets replaced
      for (const old of this.sockets(uid)) {
        try { old.close(4000, "replaced"); } catch (e) {}
      }
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server, ["uid:" + uid]);
      server.serializeAttachment({ uid });

      const partner = this.other(uid);
      server.send(JSON.stringify({
        t: "ready",
        matchArea: this.meta.matchArea,
        partnerOnline: this.sockets(partner).length > 0,
      }));
      this.sendTo(partner, { t: "partner", online: true });

      // partner messages I now receive count as delivered
      await this.run(async () => {
        const ids = [];
        for (const m of this.messages) {
          if (m.from === partner && !m.delivered) { m.delivered = true; ids.push(m.id); }
        }
        if (ids.length) {
          await this.save();
          this.sendTo(partner, { t: "delivered", ids });
        }
      });

      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("not found", { status: 404 });
  }

  async webSocketMessage(ws, message) {
    let msg;
    try { msg = JSON.parse(message); } catch (e) { return; }
    const { uid } = ws.deserializeAttachment() || {};
    if (!uid) return;

    await this.run(async () => {
      if (!this.meta || this.meta.ended) return;
      const partner = this.other(uid);
      if (msg.t === "msg") await this.onMessage(uid, partner, msg);
      else if (msg.t === "seen") await this.onSeen(partner, msg);
      else if (msg.t === "typing") this.onTyping(uid, partner);
      else if (msg.t === "skip") await this.end(uid, "skip", msg.area);
      else if (msg.t === "leave") await this.end(uid, "leave");
    });
  }

  async webSocketClose(ws, code) {
    if (code === 4000) return;   // replaced by a newer tab, not a real leave
    const { uid } = ws.deserializeAttachment() || {};
    if (!uid) return;
    await this.run(async () => {
      if (!this.meta || this.meta.ended) return;
      const others = this.sockets(uid).filter(s => s !== ws);
      if (others.length === 0) await this.end(uid, "leave");
    });
  }

  async onMessage(uid, partner, msg) {
    const now = Date.now();
    const recent = (this.msgTimes.get(uid) || []).filter(t => now - t < 5000);
    if (recent.length >= 8) {
      this.sendTo(uid, { t: "reject", cid: msg.cid, reason: "sendFail" });
      return;
    }
    recent.push(now);
    this.msgTimes.set(uid, recent);

    const text = String(msg.text || "").trim();
    if (!text || text.length > MAX_LEN) {
      this.sendTo(uid, { t: "reject", cid: msg.cid, reason: "sendFail" });
      return;
    }
    if (BLOCKED_RE.test(text)) {
      this.sendTo(uid, { t: "reject", cid: msg.cid, reason: "noShare" });
      return;
    }
    const reply = msg.reply && typeof msg.reply.body === "string"
      ? { body: String(msg.reply.body).slice(0, MAX_LEN), by: msg.reply.by === "me" ? "me" : "them" } : null;

    const id = ++this.seq;
    const online = this.sockets(partner).length > 0;
    this.messages.push({ id, from: uid, text, reply, delivered: online, seen: false });
    if (this.messages.length > 300) this.messages.shift();
    await this.save();

    this.sendTo(uid, { t: "ack", cid: msg.cid, id });
    this.sendTo(partner, { t: "msg", id, text, reply });
    if (online) this.sendTo(uid, { t: "delivered", ids: [id] });
  }

  async onSeen(partner, msg) {
    // the person who just read messages from `partner` tells us how far they read
    const upTo = Number(msg.upTo) || 0;
    const ids = [];
    for (const m of this.messages) {
      if (m.from === partner && m.id <= upTo && !m.seen) {
        m.seen = true;
        m.delivered = true;
        ids.push(m.id);
      }
    }
    if (ids.length) {
      await this.save();
      this.sendTo(partner, { t: "seen", ids });
    }
  }

  onTyping(uid, partner) {
    const now = Date.now();
    if (now - (this.lastTyping.get(uid) || 0) < TYPING_MS) return;
    this.lastTyping.set(uid, now);
    this.sendTo(partner, { t: "typing" });
  }

  // Ends the room for both. Only the person who clicked Next is requeued.
  async end(uid, reason, area) {
    if (!this.meta || this.meta.ended) return;
    const members = this.meta.members;
    const partner = this.other(uid);
    this.meta.ended = true;

    this.sendTo(partner, { t: "ended", reason: "left" });
    if (reason === "skip") this.sendTo(uid, { t: "skipped" });

    for (const m of members) {
      for (const ws of this.sockets(m)) {
        try { ws.close(1000, reason); } catch (e) {}
      }
    }

    // nothing is kept after the chat ends
    await this.ctx.storage.deleteAll();
    this.meta = null;
    this.messages = [];
    this.seq = 0;
    this.lastTyping.clear();

    const mm = this.mm();
    for (const m of members) {
      await mm.fetch("https://mm/release", { method: "POST", body: JSON.stringify({ uid: m }) });
    }
    if (reason === "skip" && AREAS.includes(area)) {
      await mm.fetch("https://mm/requeue", { method: "POST", body: JSON.stringify({ uid, area }) });
    }
  }
}
