/*
 * Aula Activa · servidor de sala
 * Un Worker de Cloudflare con un Durable Object por sala. El docente y los alumnos se conectan por
 * WebSocket seguro (wss://, puerto 443, como cualquier página web), y la sala reenvía los mensajes:
 *   alumno -> docente    y    docente -> un alumno o todos.
 * Lo único que guarda es el respaldo de la sesión del día (Excel, PDF y chat ya generados por la laptop del docente),
 * firmado con la llave de la sala. Solo se descarga con el código del control remoto y se borra solo a los 14 días.
 * Y la "cuenta" del docente: todos sus datos, CIFRADOS en su navegador con su clave antes de subir. El servidor
 * guarda un bloque ilegible. La primera cuenta creada es la dueña del servidor: desde entonces solo se aceptan
 * salas firmadas con los sellos de esa cuenta.
 * Para ser "docente" de una sala hay que firmar un desafío con la llave cuya huella va en el nombre de la sala.
 */

import { DurableObject } from "cloudflare:workers";

const ROOM_RE = /^aulaactiva-v2-[a-z0-9-]{2,40}-[0-9a-f]{10}$/;
const MAX_MSG = 16 * 1024;          // bytes por mensaje
const RATE_STUDENT = 40;            // mensajes por segundo de cada alumno
const RATE_HOST = 1500;             // el docente reparte a toda la clase
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const SIGN = { name: "ECDSA", hash: "SHA-256" };

const BK_MAX = 1900 * 1024;         // tamaño máximo del respaldo
const BK_TTL = 14 * 24 * 3600 * 1000; // se borra solo a los 14 días
const CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST, OPTIONS", "access-control-allow-headers": "content-type", "cache-control": "no-store" };
const AC_MAX = 20 * 1024 * 1024;      // tamaño máximo de la cuenta cifrada
const AC_CHUNK = 1500 * 1024;         // se guarda en trozos (cada valor del almacenamiento admite hasta 2 MB)
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const unb64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
const rid = () => crypto.randomUUID().replace(/-/g, "").slice(0, 12);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/cuenta") {
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { ...CORS, "access-control-allow-methods": "GET, PUT, OPTIONS", "access-control-allow-headers": "content-type, x-token" } });
      const id = (url.searchParams.get("id") || "").toLowerCase();
      if (!/^[0-9a-f]{32}$/.test(id)) return new Response("Cuenta no válida", { status: 400, headers: CORS });
      if (request.method !== "GET" && request.method !== "PUT") return new Response("Método no permitido", { status: 405, headers: CORS });
      return env.SALA.get(env.SALA.idFromName("cuenta:" + id)).fetch(request);
    }
    if (url.pathname === "/respaldo") {
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
      const room = (url.searchParams.get("room") || "").toLowerCase();
      if (!ROOM_RE.test(room)) return new Response("Sala no válida", { status: 400, headers: CORS });
      if (request.method !== "GET" && request.method !== "POST") return new Response("Método no permitido", { status: 405, headers: CORS });
      const stub = env.SALA.get(env.SALA.idFromName(room));
      return stub.fetch(request);
    }
    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") return new Response("Se espera una conexión WebSocket", { status: 426 });
      const room = (url.searchParams.get("room") || "").toLowerCase();
      if (!ROOM_RE.test(room)) return new Response("Sala no válida", { status: 400 });
      const stub = env.SALA.get(env.SALA.idFromName(room));
      return stub.fetch(request);
    }
    if (url.pathname === "/salud") return new Response("ok", { headers: { "content-type": "text/plain; charset=utf-8", "access-control-allow-origin": "*" } });
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Aula Activa", { status: 404 });
  }
};

const HOST_STALE = 150000;

export class Sala extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    // Responde a los "ping" de los navegadores sin despertar a la sala ni contar como uso.
    if (typeof WebSocketRequestResponsePair !== "undefined" && ctx.setWebSocketAutoResponse)
      ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  att(ws) { try { return ws.deserializeAttachment() || {}; } catch (e) { return {}; } }
  // ¿Sigue vivo el docente? Su página manda "ping" cada 25-60 s. Si pasan más de 2,5 min sin señal,
  // la conexión es un "zombi" (laptop suspendida, WiFi caído): se cierra para no dejar a los alumnos esperando.
  alive(ws) {
    const a = this.att(ws); let t = a.t || 0;
    try { const r = this.ctx.getWebSocketAutoResponseTimestamp && this.ctx.getWebSocketAutoResponseTimestamp(ws); if (r) t = Math.max(t, +r); } catch (e) {}
    return Date.now() - t < HOST_STALE;
  }
  host() {
    for (const ws of this.ctx.getWebSockets("host")) {
      if (!this.att(ws).ok) continue;
      if (this.alive(ws)) return ws;
      this.shut(ws, 4006, "Sin señal del docente");
    }
    return null;
  }
  students() { return this.ctx.getWebSockets("student"); }
  send(ws, obj) { try { ws.send(JSON.stringify(obj)); } catch (e) {} }
  shut(ws, code, why) { try { ws.close(code, why); } catch (e) {} }

  async fetch(request) {
    const url = new URL(request.url);
    const room = (url.searchParams.get("room") || "").toLowerCase();
    if (url.pathname === "/respaldo") return this.respaldo(request, url, room);
    if (url.pathname === "/cuenta") return this.cuenta(request, url);
    if (url.pathname === "/cfg") return this.cfg(url);
    const role = url.searchParams.get("role") === "host" ? "host" : "student";
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    if (role === "host") {
      const n = rid() + rid();
      this.ctx.acceptWebSocket(server, ["host"]);
      server.serializeAttachment({ role: "host", ok: false, room, n });
      this.send(server, { sys: "challenge", n });
    } else {
      const cid = rid();
      this.ctx.acceptWebSocket(server, ["student", "c:" + cid]);
      server.serializeAttachment({ role: "student", cid });
      const h = this.host();
      if (!h) this.shut(server, 4004, "La clase no está abierta");
      else { this.send(server, { sys: "ready" }); this.send(h, { sys: "join", cid }); }
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  limited(ws, a) {
    const now = Date.now();
    if (!a.w || now - a.w > 1000) { a.w = now; a.k = 0; }
    a.k++;
    ws.serializeAttachment(a);
    return a.k > (a.role === "host" ? RATE_HOST : RATE_STUDENT);
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > MAX_MSG) return;
    if (raw === "ping") { try { ws.send("pong"); } catch (e) {} const p = this.att(ws); if (p.role === "host") { p.t = Date.now(); ws.serializeAttachment(p); } return; }
    const a = this.att(ws);
    if (this.limited(ws, a)) return;
    let msg; try { msg = JSON.parse(raw); } catch (e) { return; }
    if (!msg || typeof msg !== "object") return;

    if (a.role === "host" && !a.ok) {
      if (msg.sys !== "auth") return;
      if (!(await this.verifyHost(a, msg))) { this.shut(ws, a.notAllowed ? 4007 : 4003, a.notAllowed ? "Este servidor no admite tu sala" : "Firma del docente no válida"); return; }
      a.ok = true; a.t = Date.now(); ws.serializeAttachment(a);
      for (const other of this.ctx.getWebSockets("host")) if (other !== ws && this.att(other).ok) this.shut(other, 4001, "La sala se abrió en otra ventana");
      this.send(ws, { sys: "ok" });
      // Un docente nuevo (o que recargó la página): los alumnos se reconectan y vuelven a verificar la sala.
      for (const s of this.students()) this.shut(s, 4005, "La sala se reinició");
      return;
    }

    if (a.role === "host") {
      if (!msg.to || msg.m === undefined) return;
      const out = JSON.stringify(msg.m);
      const targets = msg.to === "*" ? this.students() : this.ctx.getWebSockets("c:" + String(msg.to).slice(0, 20));
      for (const s of targets) { try { s.send(out); } catch (e) {} }
      return;
    }

    // alumno -> docente
    const h = this.host();
    if (!h) { this.shut(ws, 4005, "El docente salió de la sala"); return; }
    this.send(h, { from: a.cid, m: msg });
  }

  // ---------- respaldo de la sesión ----------
  // POST: la laptop sube {pub, sig, ts, rt, body}. Se verifica que la llave sea la de la sala y que la firma cubra
  //       la sala, la hora y el contenido. rt es el hash del código del control: el único que podrá descargarlo.
  // GET:  ?c=<código del control>  → devuelve el respaldo.  ?c=...&info=1 → solo la hora y la clase.
  async respaldo(request, url, room) {
    const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { ...CORS, "content-type": "application/json; charset=utf-8" } });
    if (request.method === "POST") {
      const len = +(request.headers.get("content-length") || 0); if (len > BK_MAX + 4096) return J({ error: "Respaldo demasiado grande" }, 413);
      let m; try { const t = await request.text(); if (t.length > BK_MAX + 4096) return J({ error: "Respaldo demasiado grande" }, 413); m = JSON.parse(t); } catch (e) { return J({ error: "Formato no válido" }, 400); }
      const ts = +m.ts || 0, body = String(m.body || ""), rt = String(m.rt || "");
      if (!body || !/^[0-9a-f]{64}$/.test(rt) || Math.abs(Date.now() - ts) > 10 * 60 * 1000) return J({ error: "Respaldo no válido" }, 400);
      try {
        const pub = unb64(String(m.pub || ""));
        const fp = hex(await crypto.subtle.digest("SHA-256", pub)).slice(0, 10);
        if (!room.endsWith("-" + fp)) return J({ error: "La llave no es la de esta sala" }, 403);
      if (!(await this.fpOk(fp))) return J({ error: "Este servidor no admite tu sala" }, 403);
        const key = await crypto.subtle.importKey("raw", pub, ECDSA, false, ["verify"]);
        const bh = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)));
        const ok = await crypto.subtle.verify(SIGN, key, unb64(String(m.sig || "")), new TextEncoder().encode("aula-activa-save|" + room + "|" + ts + "|" + rt + "|" + bh));
        if (!ok) return J({ error: "Firma no válida" }, 403);
      } catch (e) { return J({ error: "Firma no válida" }, 403); }
      const prev = await this.ctx.storage.get("bkts"); if (prev && ts <= prev) return J({ ok: true, ts: prev });
      let meta = {}; try { const b = JSON.parse(body); meta = { d: String(b.d || "").slice(0, 10), cls: String(b.cls || "").slice(0, 80) }; } catch (e) {}
      await this.ctx.storage.put({ bk: body, bkts: ts, bkrt: rt, bkmeta: meta });
      await this.ctx.storage.setAlarm(Date.now() + BK_TTL);
      return J({ ok: true, ts });
    }
    const c = String(url.searchParams.get("c") || "");
    if (!/^[0-9a-f]{16,64}$/.test(c)) return J({ error: "Falta el código del control" }, 400);
    const [rt, ts] = [await this.ctx.storage.get("bkrt"), await this.ctx.storage.get("bkts")];
    if (!rt) return J({ error: "Todavía no hay respaldo de esta sala" }, 404);
    const h = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(c)));
    if (h !== rt) return J({ error: "El código del control no coincide" }, 403);
    if (url.searchParams.get("info")) return J({ ok: true, ts, meta: (await this.ctx.storage.get("bkmeta")) || {} });
    return new Response(await this.ctx.storage.get("bk"), { headers: { ...CORS, "content-type": "application/json; charset=utf-8" } });
  }
  async alarm() { await this.ctx.storage.delete(["bk", "bkts", "bkrt", "bkmeta"]); }

  // ---------- dueño del servidor y sellos admitidos ----------
  cfgStub() { return this.env.SALA.get(this.env.SALA.idFromName("config:dueno")); }
  async cfgCall(q) { try { const r = await this.cfgStub().fetch(new Request("https://cfg/cfg?" + new URLSearchParams(q))); return await r.json(); } catch (e) { return {}; } }
  async fpOk(fp) {
    const now = Date.now();
    if (this._fpc && this._fpc.fp === fp && now - this._fpc.t < 120000) return this._fpc.ok;
    const r = await this.cfgCall({ op: "check", fp }); const ok = r.ok !== false;
    this._fpc = { fp, ok, t: now }; return ok;
  }
  async cfg(url) {
    const op = url.searchParams.get("op"), id = url.searchParams.get("id") || "", fp = url.searchParams.get("fp") || "";
    const C = (await this.ctx.storage.get("cfg")) || { owner: "", fps: [] };
    const J = o => new Response(JSON.stringify(o), { headers: { "content-type": "application/json" } });
    if (op === "check") return J({ ok: !C.fps.length || C.fps.includes(fp) });
    if (op === "owner") return J({ has: !!C.owner });
    if (op === "claim") { if (!C.owner) { C.owner = id; await this.ctx.storage.put("cfg", C); } return J({ ok: C.owner === id }); }
    if (op === "addfp") { if (C.owner === id && /^[0-9a-f]{10}$/.test(fp) && !C.fps.includes(fp)) { C.fps.push(fp); if (C.fps.length > 20) C.fps.shift(); await this.ctx.storage.put("cfg", C); } return J({ ok: C.owner === id }); }
    return J({ ok: false });
  }
  // ---------- cuenta cifrada del docente ----------
  // GET (cabecera x-token) → {ver, ts, blob}.  PUT {tok, ver, blob, fp} → guarda si ver coincide con la versión actual.
  async cuenta(request, url) {
    const H = { ...CORS, "access-control-allow-methods": "GET, PUT, OPTIONS", "access-control-allow-headers": "content-type, x-token", "content-type": "application/json; charset=utf-8" };
    const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: H });
    const id = (url.searchParams.get("id") || "").toLowerCase();
    const M = await this.ctx.storage.get("acmeta");
    const th = async t => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(t || ""))));
    if (request.method === "GET") {
      if (!M) { const o = await this.cfgCall({ op: "owner" }); return J({ error: o.has ? "Clave incorrecta" : "No existe una cuenta con esa clave", owned: !!o.has }, 404); }
      if ((await th(request.headers.get("x-token"))) !== M.tokh) return J({ error: "Clave incorrecta" }, 403);
      const parts = []; for (let i = 0; i < M.n; i++) parts.push(await this.ctx.storage.get("ac" + i));
      return J({ ver: M.ver, ts: M.ts, blob: parts.join("") });
    }
    const len = +(request.headers.get("content-length") || 0); if (len > AC_MAX + 8192) return J({ error: "Tus datos son demasiado grandes" }, 413);
    let m; try { const t = await request.text(); if (t.length > AC_MAX + 8192) return J({ error: "Tus datos son demasiado grandes" }, 413); m = JSON.parse(t); } catch (e) { return J({ error: "Formato no válido" }, 400); }
    const tok = String(m.tok || ""), blob = String(m.blob || ""), ver = +m.ver || 0;
    if (!/^[0-9a-f]{64}$/.test(tok) || !blob) return J({ error: "Datos no válidos" }, 400);
    const tokh = await th(tok);
    if (M && M.tokh !== tokh) return J({ error: "Clave incorrecta" }, 403);
    if (Date.now() - (this._lastPut || 0) < 800) return J({ error: "Demasiado rápido" }, 429);
    this._lastPut = Date.now();
    if (!M) { const c = await this.cfgCall({ op: "claim", id }); if (!c.ok) return J({ error: "Este servidor ya tiene dueño: solo su cuenta puede guardar datos aquí" }, 403); }
    if (M && ver !== M.ver) return J({ error: "Hay una versión más nueva guardada desde otra computadora", ver: M.ver, ts: M.ts }, 409);
    const n = Math.ceil(blob.length / AC_CHUNK), put = {};
    for (let i = 0; i < n; i++) put["ac" + i] = blob.slice(i * AC_CHUNK, (i + 1) * AC_CHUNK);
    const nv = (M ? M.ver : 0) + 1, ts = Date.now();
    for (const k of Object.keys(put)) await this.ctx.storage.put(k, put[k]);
    if (M && M.n > n) for (let i = n; i < M.n; i++) await this.ctx.storage.delete("ac" + i);
    await this.ctx.storage.put("acmeta", { tokh, ver: nv, ts, n });
    if (/^[0-9a-f]{10}$/.test(String(m.fp || ""))) await this.cfgCall({ op: "addfp", id, fp: m.fp });
    return J({ ok: true, ver: nv, ts });
  }

  async verifyHost(a, msg) {
    try {
      const pub = unb64(String(msg.pub || ""));
      const fp = hex(await crypto.subtle.digest("SHA-256", pub)).slice(0, 10);
      if (!a.room.endsWith("-" + fp)) return false;
      if (!(await this.fpOk(fp))) { a.notAllowed = true; return false; }
      const key = await crypto.subtle.importKey("raw", pub, ECDSA, false, ["verify"]);
      return await crypto.subtle.verify(SIGN, key, unb64(String(msg.sig || "")), new TextEncoder().encode("aula-activa-host|" + a.room + "|" + a.n));
    } catch (e) { return false; }
  }

  async webSocketClose(ws, code, reason) {
    // Completa el cierre, como pide Cloudflare para las conexiones que hibernan.
    try { if (code >= 1000 && code < 5000 && ![1004, 1005, 1006, 1015].includes(code)) ws.close(code, reason); else ws.close(); } catch (e) {}
    this.gone(ws);
  }
  async webSocketError(ws) { this.gone(ws); }
  gone(ws) {
    const a = this.att(ws);
    if (a.role === "student") { const h = this.host(); if (h) this.send(h, { sys: "leave", cid: a.cid }); return; }
    if (a.role === "host" && a.ok && !this.ctx.getWebSockets("host").some(o => o !== ws && this.att(o).ok))
      for (const s of this.students()) this.shut(s, 4005, "El docente salió de la sala");
  }
}
