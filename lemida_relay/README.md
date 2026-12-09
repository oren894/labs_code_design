# Lemida relay (claude.ai connector)

```
claude.ai --(HTTPS, secret URL)--> Cloudflare Worker --(WebSocket, opened FROM your PC)--> agent.py --> Lemida
```

The Worker never sees your Moodle token. The agent runs on your computer, so Lemida sees
your normal home/campus IP. The connector works only while the agent is running.

## 1. Deploy the Worker (once, from your computer)
```bash
cd lemida_relay
npm install
npx wrangler login
openssl rand -hex 32 | npx wrangler secret put AGENT_SECRET     # note this value
openssl rand -hex 32 | npx wrangler secret put MCP_PATH_SECRET   # note this value
npx wrangler deploy
```
Wrangler prints `https://lemida-relay.<you>.workers.dev`.
(`secret put` reads from stdin, so print the values first with `openssl rand -hex 32` and reuse them below.)

## 2. Run the agent (whenever you want Claude to reach Lemida)
```bash
pip install "mcp<2" httpx websockets
export RELAY_URL=wss://lemida-relay.<you>.workers.dev/agent
export AGENT_SECRET=<same as above>
export MOODLE_TOKEN=<your Lemida token>
python lemida_relay/agent.py
```

## 3. Add the connector in claude.ai
Settings -> Connectors -> Add custom connector, URL:
`https://lemida-relay.<you>.workers.dev/mcp/<MCP_PATH_SECRET>`

Treat that URL like a password: anyone with it can read your Lemida while the agent runs.
To rotate it, `wrangler secret put MCP_PATH_SECRET` again and update the connector.
