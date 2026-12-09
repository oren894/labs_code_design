// Lemida relay: a remote MCP server with GitHub sign-in (OAuth 2.1 for MCP clients).
// Multi-user: anyone allowed by ALLOWED_GITHUB_USERS ("*" = any GitHub account) signs in with
// GitHub and reaches ONLY their own agent (one Hub per GitHub user id).
// Tool calls are forwarded over a WebSocket to an agent on that user's own computer.
// The Worker never sees any Moodle token.
//
// Bindings / config (see README):
//   OAUTH_KV              KV namespace used by the OAuth library
//   HUB                   Durable Object (relay to the local agent)
//   ALLOWED_GITHUB_USERS  var: comma-separated GitHub logins, or * for any account
//   GITHUB_CLIENT_ID      var: GitHub OAuth App client id
//   GITHUB_CLIENT_SECRET  secret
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

const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const rpcResult = (id, result) => ({ jsonrpc: "2.0", id, result });
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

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
async function handleRpc(msg, hub) {
  const { id, method, params } = msg;
  switch (method) {
    case "initialize":
      return rpcResult(id, {
        protocolVersion: params?.protocolVersion ?? "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "lemida-relay", version: "2.0.0" },
      });
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: await (await hub.fetch(new Request("https://hub/tools"))).json() });
    case "tools/call": {
      const r = await hub.fetch(new Request("https://hub/call", {
        method: "POST",
        body: JSON.stringify({ name: params?.name, args: params?.arguments }),
      }));
      const body = await r.json();
      if (body.error) return rpcResult(id, { content: [{ type: "text", text: body.error }], isError: true });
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
    return Response.json(await handleRpc(msg, hubFor(env, ctx.props.userId)));
  },
};

// ---------------------------------------------------------------- sign-in (GitHub)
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
    const { state, headers } = await oauth.beginUpstream(approved.request, { data: {}, headers: approved.headers });
    const gh = new URL("https://github.com/login/oauth/authorize");
    gh.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
    gh.searchParams.set("redirect_uri", `${new URL(req.url).origin}/callback`);
    gh.searchParams.set("state", state);
    gh.searchParams.set("allow_signup", "false");
    headers.set("Location", gh.toString());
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
    const { request: original, headers } = await oauth.finishUpstream(req);
    const params = new URL(req.url).searchParams;
    if (params.get("error") || !params.get("code")) {
      headers.set("Location", authorizationErrorRedirect(original, "access_denied"));
      return new Response(null, { status: 302, headers });
    }
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code: params.get("code"),
        redirect_uri: `${new URL(req.url).origin}/callback`,
      }),
    });
    const { access_token } = await tokenRes.json();
    const userRes = access_token && await fetch("https://api.github.com/user", {
      headers: { Authorization: `Bearer ${access_token}`, "User-Agent": "lemida-relay", Accept: "application/vnd.github+json" },
    });
    const user = userRes?.ok ? await userRes.json() : null;
    if (!user || !isAllowed(env, user.login)) {
      headers.set("Location", authorizationErrorRedirect(original, "access_denied"));
      return new Response(null, { status: 302, headers });
    }
    const { redirectTo } = await oauth.completeAuthorization({
      request: original,
      userId: String(user.id),
      metadata: {},
      scope: original.scope,
      props: { login: user.login, userId: String(user.id) }, // the GitHub token is not kept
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
  await env.OAUTH_KV.put(`setup:${state}`, "1", { expirationTtl: 600 });
  const gh = new URL("https://github.com/login/oauth/authorize");
  gh.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  gh.searchParams.set("redirect_uri", `${new URL(req.url).origin}/callback/setup`);
  gh.searchParams.set("state", state);
  gh.searchParams.set("allow_signup", "false");
  return new Response(null, {
    status: 302,
    headers: { Location: gh.toString(), "Set-Cookie": `__Host-setup=${state}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600` },
  });
}

async function setupCallback(req, env) {
  const params = new URL(req.url).searchParams;
  const state = params.get("state") ?? "";
  const cookie = (req.headers.get("Cookie") ?? "").match(/__Host-setup=([^;]+)/)?.[1];
  const known = state && await env.OAUTH_KV.get(`setup:${state}`);
  if (!known || cookie !== state || !params.get("code")) return text("Sign-in expired. Open /setup again.");
  await env.OAUTH_KV.delete(`setup:${state}`);
  const origin = new URL(req.url).origin;
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET,
      code: params.get("code"), redirect_uri: `${origin}/callback/setup`,
    }),
  });
  const { access_token } = await tokenRes.json();
  const userRes = access_token && await fetch("https://api.github.com/user", {
    headers: { Authorization: `Bearer ${access_token}`, "User-Agent": "lemida-relay", Accept: "application/vnd.github+json" },
  });
  const user = userRes?.ok ? await userRes.json() : null;
  if (!user || !isAllowed(env, user.login)) return text("This GitHub account is not allowed.", 403);
  const secret = `${user.id}.${await hmacHex(env.AGENT_SECRET, String(user.id))}`;
  const wsUrl = origin.replace(/^http/, "ws") + "/agent";
  return new Response(`<!doctype html><meta charset="utf-8"><title>Lemida agent setup</title>
<h1>Hi ${escapeHtml(user.login)}</h1>
<p>Run this on <strong>your own computer</strong>, with your own Lemida token. Do not share the secret.</p>
<pre>pip install "mcp&lt;2" httpx websockets
export RELAY_URL=${escapeHtml(wsUrl)}
export AGENT_SECRET=${escapeHtml(secret)}
export MOODLE_TOKEN='YOUR_LEMIDA_TOKEN'
python lemida_relay/agent.py</pre>
<p>Then add <code>${escapeHtml(origin)}/mcp</code> as a custom connector in Claude.</p>`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Content-Security-Policy": "frame-ancestors 'none'", "Set-Cookie": "__Host-setup=; Path=/; Secure; HttpOnly; Max-Age=0" },
  });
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
    return providerFor(new URL(req.url).origin).fetch(req, env, ctx);
  },
};
