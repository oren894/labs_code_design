# Lemida relay (claude.ai connector, GitHub sign-in)

```
claude.ai --(OAuth: you sign in with GitHub)--> Cloudflare Worker --(WebSocket opened FROM your PC)--> agent.py --> Lemida
```

- Only the GitHub account in `ALLOWED_GITHUB_USER` (default `oren894`) can authorize the connector.
  Every request is also re-checked against that account.
- The Moodle token stays on your computer. The Worker never sees it, and does not keep your GitHub token.
- The connector works only while `agent.py` is running on your computer.

## 1. GitHub OAuth App (once)
GitHub -> Settings -> Developer settings -> OAuth Apps -> New. Homepage: your Worker URL.
Callback URL: `https://lemida-relay.<your-subdomain>.workers.dev/callback`.
Copy the client id; create a client secret.

## 2. Deploy the Worker (once, from your computer)
```bash
cd lemida_relay
npm install
npx wrangler login
npx wrangler kv namespace create OAUTH_KV      # paste the id into wrangler.toml
# edit wrangler.toml: GITHUB_CLIENT_ID, ALLOWED_GITHUB_USER
npx wrangler secret put GITHUB_CLIENT_SECRET
AGENT=$(openssl rand -hex 32); echo "AGENT_SECRET=$AGENT"; printf %s "$AGENT" | npx wrangler secret put AGENT_SECRET
npx wrangler deploy
```

## 3. Run the agent (whenever you want Claude to reach Lemida)
```bash
pip install "mcp<2" httpx websockets
export RELAY_URL=wss://lemida-relay.<your-subdomain>.workers.dev/agent
export AGENT_SECRET=<value printed above>
export MOODLE_TOKEN=<your Lemida token>
python lemida_relay/agent.py
```

## 4. Add the connector in claude.ai
Settings -> Connectors -> Add custom connector, URL `https://lemida-relay.<your-subdomain>.workers.dev/mcp`.
Claude opens a GitHub sign-in; approve it as the allowed user.
