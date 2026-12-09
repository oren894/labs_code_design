// Lemida relay: a remote MCP server with GitHub sign-in (OAuth 2.1 for MCP clients).
// Multi-user: anyone allowed by ALLOWED_GITHUB_USERS ("*" = any GitHub account) signs in with
// GitHub and reaches ONLY their own agent (one Hub per GitHub user id).
// Tool calls are forwarded over a WebSocket to an agent on that user's own computer.
// The Worker never sees any Moodle token.
//
// Bindings / config (see README):
//   HUB                   Durable Object (relay to the local agent)
//   ALLOWED_GITHUB_USERS  var: comma-separated GitHub logins, or * for any account
//   BROKER_URL           var: the EnICS identity broker, e.g. https://enics-auth.yardencarmi.com
//   BROKER_CLIENT_ID     var: this app's client id registered in the broker's clients.json
//   AGENT_SECRET          secret: master key; each user's agent secret is derived from it (see /setup)

import OAuthProvider, { AuthorizationError, CimdFetchError, authorizationErrorRedirect } from "@cloudflare/workers-oauth-provider";

const enc = new TextEncoder();

async function safeEqual(a, b) {
  const [ha, hb] = await Promise.all([a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(s))));
  return crypto.subtle.timingSafeEqual(ha, hb);
}

async function hmacHex(master, message) {
  const key = await crypto.subtle.importKey("raw", enc.encode(master), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function isAllowed(env, login) {
  const list = (env.ALLOWED_GITHUB_USERS ?? "*").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  return list.includes("*") || list.includes(String(login ?? "").toLowerCase());
}

const hubFor = (env, userId) => env.HUB.get(env.HUB.idFromName(String(userId)));


// ---------------------------------------------------------------- stored tokens (encrypted at rest)
function parseToken(value) {
  value = String(value ?? "").trim().replace(/^['"]|['"]$/g, "");
  if (value.startsWith("moodlemobile://")) value = value.split("token=")[1] ?? "";
  if (/^[0-9a-f]{32}$/i.test(value)) return value;
  try {
    const decoded = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
    const parts = decoded.split(":::");
    if (parts.length >= 2 && /^[0-9a-f]{32}$/i.test(parts[1])) return parts[1];
  } catch {}
  return null;
}

async function aesKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode(`lemida-token-key:${env.AGENT_SECRET}`));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function saveToken(env, userId, token) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(String(userId)) }, await aesKey(env), enc.encode(token)));
  await env.OAUTH_KV.put(`tok:${userId}`, `${b64(iv)}.${b64(ct)}`);
}
async function loadToken(env, userId) {
  const v = await env.OAUTH_KV.get(`tok:${userId}`);
  if (!v) return null;
  const [iv, ct] = v.split(".");
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: enc.encode(String(userId)) }, await aesKey(env), unb64(ct));
    return new TextDecoder().decode(pt);
  } catch { return null; }
}

class LemidaBlocked extends Error {}
const moodleBase = (env) => (env.MOODLE_URL || "https://lemida.biu.ac.il").replace(/\/$/, "");

async function moodle(env, token, fn, params = {}) {
  const base = moodleBase(env);
  const res = await fetch(`${base}/webservice/rest/server.php`, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0 lemida-relay" },
    body: new URLSearchParams({ wstoken: token, wsfunction: fn, moodlewsrestformat: "json", ...params }),
  });
  const ctype = res.headers.get("content-type") ?? "";
  if (res.status >= 300 || !ctype.includes("json")) {
    throw new LemidaBlocked(`Lemida did not answer like Moodle (HTTP ${res.status}); its bot protection may block Cloudflare.`);
  }
  const data = await res.json();
  if (data && data.exception) throw new Error(`${data.errorcode}: ${data.message}`);
  return data;
}

const TOOLS = [
  { name: "set_lemida_token", description: "Save the user's Lemida (Moodle mobile) token so the other tools work. Accepts the raw token or the whole moodlemobile://token=... link. The token is validated, then stored encrypted.",
    inputSchema: { type: "object", properties: { token: { type: "string" } }, required: ["token"] } },
  { name: "delete_lemida_token", description: "Delete the user's saved Lemida token.", inputSchema: { type: "object", properties: {} } },
  { name: "site_info", description: "Return the logged-in user's name/id and the Moodle site details.", inputSchema: { type: "object", properties: {} } },
  { name: "list_courses", description: "List the courses the user is enrolled in.", inputSchema: { type: "object", properties: {} } },
  { name: "get_assignments", description: "List assignments (name, due date, description). Omit course_id for all courses.",
    inputSchema: { type: "object", properties: { course_id: { type: "integer" } } } },
  { name: "get_submission_status", description: "Show whether the user already submitted a given assignment.",
    inputSchema: { type: "object", properties: { assignment_id: { type: "integer" } }, required: ["assignment_id"] } },
  { name: "submit_assignment",
    description: "Submit work for a Lemida assignment: upload files and/or online text, saved as the user's submission. ALWAYS show the user exactly what will be sent and get their agreement first; without confirm=true nothing is sent and only a preview is returned. final=true also submits for grading, which usually cannot be undone.",
    inputSchema: { type: "object", properties: {
      assignment_id: { type: "integer" },
      text: { type: "string", description: "Online text answer (optional)." },
      files: { type: "array", items: { type: "object", properties: {
        filename: { type: "string" },
        content: { type: "string", description: "File content as plain text." },
        content_base64: { type: "string", description: "File content as base64, for binary files." } }, required: ["filename"] } },
      final: { type: "boolean", description: "Also submit for grading (default false: keep as draft)." },
      confirm: { type: "boolean", description: "Must be true to actually send." } }, required: ["assignment_id"] } },
  { name: "get_course_contents", description: "List the sections and modules (files, links, activities) of a course.",
    inputSchema: { type: "object", properties: { course_id: { type: "integer" } }, required: ["course_id"] } },
];

async function directTool(env, token, name, a = {}) {
  switch (name) {
    case "site_info": {
      const i = await moodle(env, token, "core_webservice_get_site_info");
      return { sitename: i.sitename, fullname: i.fullname, userid: i.userid, release: i.release };
    }
    case "list_courses": {
      const { userid } = await moodle(env, token, "core_webservice_get_site_info");
      const cs = await moodle(env, token, "core_enrol_get_users_courses", { userid });
      return cs.map((c) => ({ id: c.id, name: c.fullname, shortname: c.shortname }));
    }
    case "get_assignments": {
      const r = await moodle(env, token, "mod_assign_get_assignments", a.course_id != null ? { "courseids[0]": a.course_id } : {});
      return (r.courses ?? []).flatMap((c) => (c.assignments ?? []).map((x) => ({
        course: c.fullname, course_id: c.id, assignment_id: x.id, name: x.name, duedate: x.duedate,
        description: x.intro ?? "", files: (x.introattachments ?? []).map((f) => ({ name: f.filename, url: f.fileurl })),
      })));
    }
    case "submit_assignment": {
      const files = a.files ?? [];
      if (!files.length && !a.text) throw new Error("Provide text and/or files to submit.");
      const bytesOf = (f) => f.content_base64 ? Uint8Array.from(atob(f.content_base64), (c) => c.charCodeAt(0)) : enc.encode(f.content ?? "");
      if (a.confirm !== true) {
        return { submitted: false, preview: { assignment_id: a.assignment_id, text_chars: (a.text ?? "").length,
          files: files.map((f) => ({ filename: f.filename, bytes: bytesOf(f).length })), final: !!a.final },
          note: "Nothing was sent. Show this to the user; call again with confirm=true only after they agree." };
      }
      let itemid = 0;
      for (const f of files) {
        const fd = new FormData();
        fd.set("token", token); fd.set("filearea", "draft"); fd.set("itemid", String(itemid));
        fd.set("file_1", new Blob([bytesOf(f)]), f.filename);
        const res = await fetch(`${moodleBase(env)}/webservice/upload.php`, { method: "POST", body: fd, redirect: "manual", headers: { "User-Agent": "Mozilla/5.0 lemida-relay" } });
        if (res.status >= 300 || !(res.headers.get("content-type") ?? "").includes("json")) throw new LemidaBlocked(`Upload was not answered like Moodle (HTTP ${res.status}).`);
        const out = await res.json();
        if (!Array.isArray(out) || !out[0]?.itemid) throw new Error(`Upload failed: ${out?.error ?? JSON.stringify(out).slice(0, 200)}`);
        itemid = out[0].itemid;
      }
      const params = { assignmentid: a.assignment_id };
      if (files.length) params["plugindata[files_filemanager]"] = itemid;
      if (a.text) {
        params["plugindata[onlinetext_editor][text]"] = a.text;
        params["plugindata[onlinetext_editor][format]"] = "1";
        params["plugindata[onlinetext_editor][itemid]"] = "0";
      }
      const saved = await moodle(env, token, "mod_assign_save_submission", params);
      const result = { submitted: true, saved: true, final: false, warnings: saved };
      if (a.final) {
        result.final_warnings = await moodle(env, token, "mod_assign_submit_for_grading", { assignmentid: a.assignment_id, acceptsubmissionstatement: 1 });
        result.final = true;
      }
      return result;
    }
    case "get_submission_status":
      return moodle(env, token, "mod_assign_get_submission_status", { assignid: a.assignment_id });
    case "get_course_contents": {
      const secs = await moodle(env, token, "core_course_get_contents", { courseid: a.course_id });
      return secs.map((x) => ({ section: x.name, modules: (x.modules ?? []).map((m) => ({ name: m.name, type: m.modname, url: m.url })) }));
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ---------------------------------------------------------------- setup session (signed cookie)
async function makeSession(env, userId, login) {
  const exp = Math.floor(Date.now() / 1000) + 1800;
  const body = `${userId}.${exp}.${encodeURIComponent(login)}`;
  return `${body}.${await hmacHex(env.AGENT_SECRET, `session:${body}`)}`;
}
async function readSession(req, env) {
  const v = (req.headers.get("Cookie") ?? "").match(/__Host-sess=([^;]+)/)?.[1];
  if (!v) return null;
  const i = v.lastIndexOf(".");
  const body = v.slice(0, i), mac = v.slice(i + 1);
  if (!(await safeEqual(mac, await hmacHex(env.AGENT_SECRET, `session:${body}`)))) return null;
  const [userId, exp, login] = body.split(".");
  if (Number(exp) < Date.now() / 1000) return null;
  return { userId, login: decodeURIComponent(login) };
}

const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const rpcResult = (id, result) => ({ jsonrpc: "2.0", id, result });
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

// ---------------------------------------------------------------- KV replacement on a Durable Object
// The deploy token may not allow Workers KV, so the OAuth library's "OAUTH_KV" is backed by a
// SQLite Durable Object that implements the small part of the KV API the library uses.
export class Store {
  constructor(ctx) {
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER, meta TEXT)");
  }
  async fetch(req) {
    const { op, key, value, ttl, expiration, metadata, prefix, limit, cursor } = await req.json();
    const now = Math.floor(Date.now() / 1000);
    const row = () => {
      const r = this.sql.exec("SELECT v, exp, meta FROM kv WHERE k = ?", key).toArray()[0];
      if (r && r.exp !== null && r.exp <= now) { this.sql.exec("DELETE FROM kv WHERE k = ?", key); return null; }
      return r ?? null;
    };
    switch (op) {
      case "get": { const r = row(); return Response.json({ value: r?.v ?? null, metadata: r?.meta ? JSON.parse(r.meta) : null }); }
      case "put": {
        const exp = expiration ?? (ttl ? now + ttl : null);
        this.sql.exec("INSERT OR REPLACE INTO kv (k, v, exp, meta) VALUES (?, ?, ?, ?)", key, value, exp, metadata == null ? null : JSON.stringify(metadata));
        return Response.json({});
      }
      case "delete": this.sql.exec("DELETE FROM kv WHERE k = ?", key); return Response.json({});
      case "list": {
        this.sql.exec("DELETE FROM kv WHERE exp IS NOT NULL AND exp <= ?", now);
        const like = (prefix ?? "").replace(/[\\%_]/g, "\\$&") + "%";
        const n = Math.min(limit ?? 1000, 1000);
        const rows = this.sql.exec("SELECT k, exp, meta FROM kv WHERE k LIKE ? ESCAPE '\\' AND k > ? ORDER BY k LIMIT ?", like, cursor ?? "", n + 1).toArray();
        const page = rows.slice(0, n);
        return Response.json({
          keys: page.map((r) => ({ name: r.k, ...(r.exp !== null ? { expiration: r.exp } : {}), ...(r.meta ? { metadata: JSON.parse(r.meta) } : {}) })),
          list_complete: rows.length <= n,
          cursor: rows.length > n ? page[page.length - 1].k : undefined,
        });
      }
    }
    return new Response("bad op", { status: 400 });
  }
}

function storeKV(ns) {
  const call = async (body) =>
    (await ns.get(ns.idFromName("kv")).fetch("https://store/", { method: "POST", body: JSON.stringify(body) })).json();
  const typed = (v, opts) => {
    const type = typeof opts === "string" ? opts : opts?.type;
    if (v === null) return null;
    return type === "json" ? JSON.parse(v) : v;
  };
  return {
    async get(key, opts) { return typed((await call({ op: "get", key })).value, opts); },
    async getWithMetadata(key, opts) { const r = await call({ op: "get", key }); return { value: typed(r.value, opts), metadata: r.metadata }; },
    async put(key, value, o = {}) {
      await call({ op: "put", key, value: typeof value === "string" ? value : String(value),
        ttl: o.expirationTtl, expiration: o.expiration, metadata: o.metadata });
    },
    async delete(key) { await call({ op: "delete", key }); },
    async list(o = {}) { return call({ op: "list", prefix: o.prefix, limit: o.limit, cursor: o.cursor }); },
  };
}

// ---------------------------------------------------------------- relay hub
export class Hub {
  constructor() {
    this.agent = null;
    this.pending = new Map();
    this.tools = [];
  }

  async fetch(req) {
    const path = new URL(req.url).pathname;

    if (path === "/agent") {
      if (req.headers.get("Upgrade") !== "websocket") return new Response("expected websocket", { status: 426 });
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      if (this.agent) { try { this.agent.close(1000, "replaced"); } catch {} }
      this.agent = server;
      server.addEventListener("message", (e) => {
        let m;
        try { m = JSON.parse(e.data); } catch { return; }
        if (m.type === "hello") this.tools = m.tools ?? [];
        else if (m.type === "result") {
          const done = this.pending.get(m.id);
          if (done) { this.pending.delete(m.id); done(m); }
        }
      });
      server.addEventListener("close", () => { if (this.agent === server) this.agent = null; });
      return new Response(null, { status: 101, webSocket: client });
    }

    if (path === "/tools") return Response.json(this.tools);

    if (path === "/call") {
      const { name, args } = await req.json();
      if (!this.agent) return Response.json({ error: "The local Lemida agent is offline." }, { status: 503 });
      const id = crypto.randomUUID();
      const reply = new Promise((resolve, reject) => {
        const timer = setTimeout(() => { this.pending.delete(id); reject(new Error("timeout")); }, 60_000);
        this.pending.set(id, (m) => { clearTimeout(timer); resolve(m); });
      });
      this.agent.send(JSON.stringify({ type: "call", id, name, args: args ?? {} }));
      try { return Response.json(await reply); }
      catch { return Response.json({ error: "Timed out waiting for the local agent." }, { status: 504 }); }
    }
    return new Response("not found", { status: 404 });
  }
}

// ---------------------------------------------------------------- MCP (resource) side
async function handleRpc(msg, ctx) {
  const { id, method, params } = msg;
  const { env, userId } = ctx;
  switch (method) {
    case "initialize":
      return rpcResult(id, {
        protocolVersion: params?.protocolVersion ?? "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "Lemida", title: "Lemida (Bar-Ilan)", version: "3.1.0" },
      });
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: TOOLS });
    case "tools/call": {
      const fail = (t) => rpcResult(id, { content: [{ type: "text", text: t }], isError: true });
      if (params?.name === "set_lemida_token") {
        const t = parseToken(params?.arguments?.token);
        if (!t) return fail("That does not look like a Lemida token.");
        try {
          const info = await moodle(env, t, "core_webservice_get_site_info");
          await saveToken(env, userId, t);
          return rpcResult(id, { content: [{ type: "text", text: `Saved. Lemida says you are ${info.fullname}. Do not paste the token again.` }], isError: false });
        } catch (e) { return fail(`Not saved: ${e.message}${e instanceof LemidaBlocked ? " Use the local agent instead." : ""}`); }
      }
      if (params?.name === "delete_lemida_token") {
        await env.OAUTH_KV.delete(`tok:${userId}`);
        return rpcResult(id, { content: [{ type: "text", text: "Deleted." }], isError: false });
      }
      const token = await loadToken(env, userId);
      if (token) {
        try {
          const out = await directTool(env, token, params?.name, params?.arguments ?? {});
          return rpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], isError: false });
        } catch (e) { return fail(`${e.message}`); }
      }
      const hub = hubFor(env, userId);
      const r = await hub.fetch(new Request("https://hub/call", {
        method: "POST", body: JSON.stringify({ name: params?.name, args: params?.arguments }),
      }));
      const body = await r.json();
      if (body.error) return fail(`${body.error} Ask me to call set_lemida_token with your token (or open ${ctx.origin}/setup), or start your local agent.`);
      return rpcResult(id, { content: [{ type: "text", text: body.text }], isError: !!body.isError });
    }
    default:
      return rpcError(id ?? null, -32601, `Method not found: ${method}`);
  }
}

const apiHandler = {
  async fetch(req, env, ctx) {
    // Defense in depth: the token's owner must still be allowed.
    if (!ctx.props?.userId || !isAllowed(env, ctx.props.login)) {
      return new Response("forbidden", { status: 403 });
    }
    if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
    let msg;
    try { msg = await req.json(); } catch { return Response.json(rpcError(null, -32700, "Parse error"), { status: 400 }); }
    if (Array.isArray(msg)) return Response.json(rpcError(null, -32600, "Batches not supported"), { status: 400 });
    if (msg.id === undefined) return new Response(null, { status: 202 }); // notification
    return Response.json(await handleRpc(msg, { env, userId: ctx.props.userId, origin: new URL(req.url).origin }));
  },
};

// ---------------------------------------------------------------- EnICS identity broker (GitHub sign-in)
const b64url = (u8) => b64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function newPkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48))); // 64 chars
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(verifier))));
  return { verifier, challenge };
}

function brokerAuthorizeUrl(env, redirectUri, state, challenge) {
  const u = new URL(`${env.BROKER_URL}/auth/authorize`);
  u.searchParams.set("client_id", env.BROKER_CLIENT_ID);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("state", state);
  u.searchParams.set("code_challenge", challenge);
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

// Returns { userId, login } for an active organization member, or null.
async function brokerExchange(env, redirectUri, code, verifier) {
  const res = await fetch(`${env.BROKER_URL}/auth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code", client_id: env.BROKER_CLIENT_ID,
      redirect_uri: redirectUri, code, code_verifier: verifier,
    }),
  });
  if (!res.ok) return null;
  const who = await res.json();
  const m = /^github:(\d+)$/.exec(who.subject ?? "");
  if (!m || who.membership !== "active" || !isAllowed(env, who.username)) return null;
  return { userId: m[1], login: who.username };
}

// ---------------------------------------------------------------- sign-in (consent + callbacks)
function consentPage(details, handle) {
  const name = escapeHtml(details.clientName);
  const origin = details.clientDomain
    ? `Published by <strong>${escapeHtml(details.clientDomain)}</strong>.`
    : "This app registered itself; its name is not verified.";
  return `<!doctype html><meta charset="utf-8"><title>Authorize ${name}</title>
<h1>Allow ${name} to read your Lemida?</h1>
<p>${origin} Access will be sent to <strong>${escapeHtml(details.redirectHost)}</strong>.</p>
<p>Next you sign in with GitHub. You only reach your own agent.</p>
<form method="post"><input type="hidden" name="handle" value="${escapeHtml(handle)}">
<p><button name="decision" value="approve">Allow</button> <button name="decision" value="deny">Deny</button></p></form>`;
}

const text = (body, status = 400) =>
  new Response(body, { status, headers: { "Content-Type": "text/plain; charset=utf-8" } });

async function authorize(req, env) {
  const oauth = env.OAUTH_PROVIDER;
  try {
    if (req.method === "GET") {
      const request = await oauth.parseAuthRequest(req);
      const details = await oauth.describeConsent(request);
      const consent = await oauth.beginConsent(request);
      consent.headers.set("Content-Type", "text/html; charset=utf-8");
      return new Response(consentPage(details, consent.handle), { headers: consent.headers });
    }
    const form = await req.formData();
    const handle = String(form.get("handle"));
    if (form.get("decision") !== "approve") {
      const denied = await oauth.denyConsent(req, handle);
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const approved = await oauth.approveConsent(req, handle, {});
    const pkce = await newPkce();
    const { state, headers } = await oauth.beginUpstream(approved.request, { data: { verifier: pkce.verifier }, headers: approved.headers });
    headers.set("Location", brokerAuthorizeUrl(env, `${new URL(req.url).origin}/callback`, state, pkce.challenge));
    return new Response(null, { status: 302, headers });
  } catch (error) {
    if (error instanceof AuthorizationError && error.redirectTo) return Response.redirect(error.redirectTo, 302);
    if (error instanceof AuthorizationError) return text(escapeHtml(error.description ?? "Authorization failed"));
    if (error instanceof CimdFetchError) return text("This app could not be verified.");
    throw error;
  }
}

async function callback(req, env) {
  const oauth = env.OAUTH_PROVIDER;
  try {
    const { request: original, data, headers } = await oauth.finishUpstream(req);
    const params = new URL(req.url).searchParams;
    if (params.get("error") || !params.get("code")) {
      headers.set("Location", authorizationErrorRedirect(original, "access_denied"));
      return new Response(null, { status: 302, headers });
    }
    const user = await brokerExchange(env, `${new URL(req.url).origin}/callback`, params.get("code"), data.verifier);
    if (!user) {
      headers.set("Location", authorizationErrorRedirect(original, "access_denied"));
      return new Response(null, { status: 302, headers });
    }
    const { redirectTo } = await oauth.completeAuthorization({
      request: original,
      userId: user.userId,
      metadata: {},
      scope: original.scope,
      props: { login: user.login, userId: user.userId }, // no GitHub token is involved
    });
    headers.set("Location", redirectTo);
    return new Response(null, { status: 302, headers });
  } catch (error) {
    if (error instanceof AuthorizationError) return text(escapeHtml(error.description ?? "Authorization failed"));
    throw error;
  }
}

// ---- /setup: a signed-in user gets their personal agent secret (derived, nothing stored)
async function setupStart(req, env) {
  const state = crypto.randomUUID() + crypto.randomUUID();
  const pkce = await newPkce();
  await env.OAUTH_KV.put(`setup:${state}`, pkce.verifier, { expirationTtl: 600 });
  return new Response(null, {
    status: 302,
    headers: {
      Location: brokerAuthorizeUrl(env, `${new URL(req.url).origin}/callback/setup`, state, pkce.challenge),
      "Set-Cookie": `__Host-setup=${state}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`,
    },
  });
}

async function setupCallback(req, env) {
  const params = new URL(req.url).searchParams;
  const state = params.get("state") ?? "";
  const cookie = (req.headers.get("Cookie") ?? "").match(/__Host-setup=([^;]+)/)?.[1];
  const verifier = state && await env.OAUTH_KV.get(`setup:${state}`);
  if (!verifier || cookie !== state || !params.get("code")) return text("Sign-in expired. Open /setup again.");
  await env.OAUTH_KV.delete(`setup:${state}`);
  const origin = new URL(req.url).origin;
  const user = await brokerExchange(env, `${origin}/callback/setup`, params.get("code"), verifier);
  if (!user) return text("This account is not allowed.", 403);
  const sess = await makeSession(env, user.userId, user.login);
  const page = await setupPage(req, env, user.userId, user.login, "");
  page.headers.append("Set-Cookie", `__Host-sess=${sess}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=1800`);
  page.headers.append("Set-Cookie", "__Host-setup=; Path=/; Secure; HttpOnly; Max-Age=0");
  return page;
}

const pageHeaders = () => new Headers({
  "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
});

async function setupPage(req, env, userId, login, message) {
  const origin = new URL(req.url).origin;
  const has = !!(await loadToken(env, userId));
  const secret = `${userId}.${await hmacHex(env.AGENT_SECRET, String(userId))}`;
  const wsUrl = origin.replace(/^http/, "ws") + "/agent";
  return new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Lemida connector</title><style>body{font:16px system-ui;max-width:640px;margin:2rem auto;padding:0 1rem}
input[type=password]{width:100%;padding:.5rem}code,pre{background:#eee;padding:.2rem .4rem;overflow:auto}.ok{color:#080}.err{color:#b00}</style>
<h1>Hi ${escapeHtml(login)}</h1>
${message ? `<p class="${message.startsWith("OK") ? "ok" : "err"}">${escapeHtml(message)}</p>` : ""}
<h2>1. Your Lemida token ${has ? '<span class="ok">(saved)</span>' : ""}</h2>
<form method="post" action="/setup/token" autocomplete="off">
<p>Paste the token (or the whole <code>moodlemobile://token=...</code> link). It is encrypted before it is stored, and only used to read your Lemida.</p>
<input type="password" name="token" required placeholder="token" autocomplete="off">
<p><button>Save token</button></p></form>
${has ? '<form method="post" action="/setup/delete"><button>Delete my saved token</button></form>' : ""}
<h2>2. Add the connector in Claude</h2>
<p>Settings &rarr; Connectors &rarr; Add custom connector, URL: <code>${escapeHtml(origin)}/mcp</code></p>
<details><summary>Alternative: run an agent on your own computer instead of saving the token</summary>
<pre>pip install "mcp&lt;2" httpx websockets
export RELAY_URL=${escapeHtml(wsUrl)}
export AGENT_SECRET=${escapeHtml(secret)}
export MOODLE_TOKEN='YOUR_LEMIDA_TOKEN'
python lemida_relay/agent.py</pre></details>`, { headers: pageHeaders() });
}

async function setupToken(req, env, forceDelete = false) {
  const sess = await readSession(req, env);
  if (!sess) return text("Session expired. Open /setup again.", 401);
  if (req.headers.get("Origin") !== new URL(req.url).origin) return text("bad origin", 403);
  const form = forceDelete ? new FormData() : await req.formData();
  if (forceDelete) {
    await env.OAUTH_KV.delete(`tok:${sess.userId}`);
    return setupPage(req, env, sess.userId, sess.login, "OK: token deleted.");
  }
  const token = parseToken(form.get("token"));
  if (!token) return setupPage(req, env, sess.userId, sess.login, "That does not look like a Lemida token.");
  try {
    const info = await moodle(env, token, "core_webservice_get_site_info");
    await saveToken(env, sess.userId, token);
    return setupPage(req, env, sess.userId, sess.login, `OK: saved. Lemida says you are ${info.fullname}.`);
  } catch (e) {
    const hint = e instanceof LemidaBlocked ? " Use the local-agent option below instead." : "";
    return setupPage(req, env, sess.userId, sess.login, `Not saved: ${e.message}.${hint}`);
  }
}

const defaultHandler = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/agent") {
      // Bearer "<githubUserId>.<hmac>": the HMAC proves the secret was issued by /setup.
      const bearer = (req.headers.get("Authorization") ?? "").replace(/^Bearer /, "");
      const [userId, mac] = bearer.split(".");
      if (!env.AGENT_SECRET || !/^\d+$/.test(userId ?? "") || !mac ||
          !(await safeEqual(mac, await hmacHex(env.AGENT_SECRET, userId)))) {
        return new Response("unauthorized", { status: 401 });
      }
      return hubFor(env, userId).fetch(req);
    }
    if (url.pathname === "/setup") return setupStart(req, env);
    if (url.pathname === "/callback/setup") return setupCallback(req, env);
    if (url.pathname === "/setup/token" && req.method === "POST") return setupToken(req, env);
    if (url.pathname === "/setup/delete" && req.method === "POST") {
      return setupToken(req, env, true);
    }
    if (url.pathname === "/authorize") return authorize(req, env);
    if (url.pathname === "/callback") return callback(req, env);
    return new Response("not found", { status: 404 });
  },
};

// The public origin is only known per request, so build the provider lazily and cache it.
const providers = new Map();
function providerFor(origin) {
  if (!providers.has(origin)) {
    providers.set(origin, new OAuthProvider({
      apiRoute: "/mcp",
      apiHandler,
      defaultHandler,
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/oauth/token",
      clientRegistrationEndpoint: "/oauth/register",
      scopesSupported: ["lemida:read"],
      requiredScopes: ["lemida:read"],
      resourceMetadata: { resource: `${origin}/mcp`, authorization_servers: [origin] },
    }));
  }
  return providers.get(origin);
}

export default {
  fetch(req, env, ctx) {
    const wrapped = { ...env, OAUTH_KV: storeKV(env.STORE) };
    return providerFor(new URL(req.url).origin).fetch(req, wrapped, ctx);
  },
};
