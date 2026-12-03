/*
 * Aula Activa · servidor de sala
 * Un Worker de Cloudflare con un Durable Object por sala. El docente y los alumnos se conectan por
 * WebSocket seguro (wss://, puerto 443, como cualquier página web), y la sala reenvía los mensajes:
 *   alumno -> docente    y    docente -> un alumno o todos.
 * El servidor no guarda nada: solo retransmite mientras la clase está abierta.
 * Para ser "docente" de una sala hay que firmar un desafío con la llave cuya huella va en el nombre de la sala.
 */

import { DurableObject } from "cloudflare:workers";

const ROOM_RE = /^aulaactiva-v2-[a-z0-9-]{2,40}-[0-9a-f]{10}$/;
const MAX_MSG = 16 * 1024;          // bytes por mensaje
const RATE_STUDENT = 40;            // mensajes por segundo de cada alumno
const RATE_HOST = 1500;             // el docente reparte a toda la clase
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const SIGN = { name: "ECDSA", hash: "SHA-256" };

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const unb64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
const rid = () => crypto.randomUUID().replace(/-/g, "").slice(0, 12);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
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
      if (!(await this.verifyHost(a, msg))) { this.shut(ws, 4003, "Firma del docente no válida"); return; }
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

  async verifyHost(a, msg) {
    try {
      const pub = unb64(String(msg.pub || ""));
      const fp = hex(await crypto.subtle.digest("SHA-256", pub)).slice(0, 10);
      if (!a.room.endsWith("-" + fp)) return false;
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
