// Lemida relay: a remote MCP server (Streamable HTTP, JSON responses) that forwards
// tool calls over a WebSocket to an agent running on the user's own computer.
// The Worker never sees the Moodle token; it only relays tool names, arguments and results.
//
// Secrets (wrangler secret put):
//   AGENT_SECRET     Bearer secret the local agent uses on /agent
//   MCP_PATH_SECRET  Long random string; the connector URL is https://HOST/mcp/<MCP_PATH_SECRET>

const enc = new TextEncoder();

async function safeEqual(a, b) {
  // Hash both sides so lengths always match, then compare in constant time.
  const [ha, hb] = await Promise.all(
    [a, b].map((s) => crypto.subtle.digest("SHA-256", enc.encode(s)))
  );
  return crypto.subtle.timingSafeEqual(ha, hb);
}

const rpcResult = (id, result) => ({ jsonrpc: "2.0", id, result });
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

export class Hub {
  constructor() {
    this.agent = null;
    this.pending = new Map();
    this.tools = [];
  }

  async fetch(req) {
    const path = new URL(req.url).pathname;

    if (path === "/agent") {
      if (req.headers.get("Upgrade") !== "websocket") {
        return new Response("expected websocket", { status: 426 });
      }
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      if (this.agent) {
        try { this.agent.close(1000, "replaced"); } catch {}
      }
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
      server.addEventListener("close", () => {
        if (this.agent === server) this.agent = null;
      });
      return new Response(null, { status: 101, webSocket: client });
    }

    if (path === "/tools") return Response.json(this.tools);

    if (path === "/call") {
      const { name, args } = await req.json();
      if (!this.agent) {
        return Response.json({ error: "The local Lemida agent is offline." }, { status: 503 });
      }
      const id = crypto.randomUUID();
      const reply = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pending.delete(id);
          reject(new Error("timeout"));
        }, 60_000);
        this.pending.set(id, (m) => { clearTimeout(timer); resolve(m); });
      });
      this.agent.send(JSON.stringify({ type: "call", id, name, args: args ?? {} }));
      try {
        return Response.json(await reply);
      } catch {
        return Response.json({ error: "Timed out waiting for the local agent." }, { status: 504 });
      }
    }
    return new Response("not found", { status: 404 });
  }
}

async function handleRpc(msg, hub) {
  const { id, method, params } = msg;
  switch (method) {
    case "initialize":
      return rpcResult(id, {
        protocolVersion: params?.protocolVersion ?? "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "lemida-relay", version: "1.0.0" },
      });
    case "ping":
      return rpcResult(id, {});
    case "tools/list": {
      const tools = await (await hub.fetch(new Request("https://hub/tools"))).json();
      return rpcResult(id, { tools });
    }
    case "tools/call": {
      const r = await hub.fetch(
        new Request("https://hub/call", {
          method: "POST",
          body: JSON.stringify({ name: params?.name, args: params?.arguments }),
        })
      );
      const body = await r.json();
      if (body.error) {
        return rpcResult(id, { content: [{ type: "text", text: body.error }], isError: true });
      }
      return rpcResult(id, { content: [{ type: "text", text: body.text }], isError: !!body.isError });
    }
    default:
      return rpcError(id ?? null, -32601, `Method not found: ${method}`);
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const hub = env.HUB.get(env.HUB.idFromName("main"));

    if (url.pathname === "/agent") {
      const auth = req.headers.get("Authorization") ?? "";
      if (!env.AGENT_SECRET || !(await safeEqual(auth, `Bearer ${env.AGENT_SECRET}`))) {
        return new Response("unauthorized", { status: 401 });
      }
      return hub.fetch(req);
    }

    const m = url.pathname.match(/^\/mcp\/([^/]+)$/);
    if (m) {
      if (!env.MCP_PATH_SECRET || !(await safeEqual(m[1], env.MCP_PATH_SECRET))) {
        return new Response("not found", { status: 404 });
      }
      if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
      let msg;
      try { msg = await req.json(); } catch {
        return Response.json(rpcError(null, -32700, "Parse error"), { status: 400 });
      }
      if (Array.isArray(msg)) {
        return Response.json(rpcError(null, -32600, "Batches not supported"), { status: 400 });
      }
      if (msg.id === undefined) return new Response(null, { status: 202 }); // notification
      const proxy = { fetch: (r) => hub.fetch(r) };
      return Response.json(await handleRpc(msg, proxy));
    }
    return new Response("not found", { status: 404 });
  },
};
