// Lemida relay: a remote MCP server with GitHub sign-in (OAuth 2.1 for MCP clients).
// Only the GitHub account named in ALLOWED_GITHUB_USER can authorize a client.
// Tool calls are forwarded over a WebSocket to an agent on the user's own computer.
// The Worker never sees the Moodle token.
//
// Bindings / config (see README):
//   OAUTH_KV              KV namespace used by the OAuth library
//   HUB                   Durable Object (relay to the local agent)
//   ALLOWED_GITHUB_USER   var: the only GitHub login allowed to connect
//   GITHUB_CLIENT_ID      var: GitHub OAuth App client id
//   GITHUB_CLIENT_SECRET  secret
//   AGENT_SECRET          secret: Bearer secret for the local agent on /agent

import OAuthProvider, { AuthorizationError, CimdFetchError, authorizationErrorRedirect } from "@cloudflare/workers-oauth-provider";

const enc = new TextEncoder();

async function safeEqual(a, b) {
  const [ha, hb] = await Promise.all([a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(s))));
  return crypto.subtle.timingSafeEqual(ha, hb);
}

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
    // Defense in depth: the token's owner must still be the allowed GitHub user.
    if (ctx.props?.login?.toLowerCase() !== env.ALLOWED_GITHUB_USER.toLowerCase()) {
      return new Response("forbidden", { status: 403 });
    }
    if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
    let msg;
    try { msg = await req.json(); } catch { return Response.json(rpcError(null, -32700, "Parse error"), { status: 400 }); }
    if (Array.isArray(msg)) return Response.json(rpcError(null, -32600, "Batches not supported"), { status: 400 });
    if (msg.id === undefined) return new Response(null, { status: 202 }); // notification
    const hub = env.HUB.get(env.HUB.idFromName("main"));
    return Response.json(await handleRpc(msg, hub));
  },
};

// ---------------------------------------------------------------- sign-in (GitHub)
function consentPage(details, handle, allowedUser) {
  const name = escapeHtml(details.clientName);
  const origin = details.clientDomain
    ? `Published by <strong>${escapeHtml(details.clientDomain)}</strong>.`
    : "This app registered itself; its name is not verified.";
  return `<!doctype html><meta charset="utf-8"><title>Authorize ${name}</title>
<h1>Allow ${name} to read your Lemida?</h1>
<p>${origin} Access will be sent to <strong>${escapeHtml(details.redirectHost)}</strong>.</p>
<p>Next you sign in with GitHub as <strong>${escapeHtml(allowedUser)}</strong>.</p>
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
      return new Response(consentPage(details, consent.handle, env.ALLOWED_GITHUB_USER), { headers: consent.headers });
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
    if (!user || user.login.toLowerCase() !== env.ALLOWED_GITHUB_USER.toLowerCase()) {
      headers.set("Location", authorizationErrorRedirect(original, "access_denied"));
      return new Response(null, { status: 302, headers });
    }
    const { redirectTo } = await oauth.completeAuthorization({
      request: original,
      userId: String(user.id),
      metadata: {},
      scope: original.scope,
      props: { login: user.login }, // the GitHub token is not kept
    });
    headers.set("Location", redirectTo);
    return new Response(null, { status: 302, headers });
  } catch (error) {
    if (error instanceof AuthorizationError) return text(escapeHtml(error.description ?? "Authorization failed"));
    throw error;
  }
}

const defaultHandler = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/agent") {
      const auth = req.headers.get("Authorization") ?? "";
      if (!env.AGENT_SECRET || !(await safeEqual(auth, `Bearer ${env.AGENT_SECRET}`))) {
        return new Response("unauthorized", { status: 401 });
      }
      return env.HUB.get(env.HUB.idFromName("main")).fetch(req);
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
    return providerFor(new URL(req.url).origin).fetch(req, env, ctx);
  },
};
