# Lemida relay (multi-user claude.ai connector, GitHub sign-in)

```
claude.ai --(OAuth: you sign in with GitHub)--> Cloudflare Worker --(WebSocket opened FROM your PC)--> agent.py --> Lemida
```

- Anyone allowed by `ALLOWED_GITHUB_USERS` (default `*` = any GitHub account; or a comma-separated list) can sign in.
  Each person reaches ONLY their own agent: calls are routed by GitHub user id.
- Two ways to give the connector your Lemida token. Both start at `https://<worker>/setup` (GitHub sign-in):
  1. **Paste it on that page (simplest).** The Worker validates it against Lemida, encrypts it (AES-GCM, key derived
     from `AGENT_SECRET`) and stores it in KV. The Worker then calls Lemida itself, with no computer needed.
     If Lemida's bot protection blocks Cloudflare's addresses, saving fails with a clear message: use option 2.
  2. **Run `agent.py` on your own computer.** The token never leaves it. The page shows your personal agent secret
     (derived from `AGENT_SECRET` and your GitHub id; nothing per-user is stored).
- Each person reaches only their own token/agent. GitHub tokens are not kept. "Delete my saved token" is on the page.

## 1. Sign-in: the EnICS identity broker (no GitHub OAuth App needed)
Sign-in goes through the lab's broker (`enics-auth-app`), which admits active `enics-labs-auth` members.
Register this app once in the broker's `clients.json` (then redeploy the broker), with these exact callbacks:
`https://<worker-host>/callback` and `https://<worker-host>/callback/setup`
```bash
node tools/register-client.mjs --id enics-lemida --name 'Lemida relay' \
  --redirect-uri https://<worker-host>/callback
node tools/register-client.mjs --id enics-lemida --name 'Lemida relay' --replace \
  --redirect-uri https://<worker-host>/callback --redirect-uri https://<worker-host>/callback/setup
```
(If the tool takes only one `--redirect-uri`, edit `clients.json` by hand.) `BROKER_URL` and `BROKER_CLIENT_ID` are in `wrangler.toml`.

## 2. Deploy the Worker (once, from your computer)
```bash
cd lemida_relay
npm install
npx wrangler login
npx wrangler kv namespace create OAUTH_KV      # paste the id into wrangler.toml
# edit wrangler.toml if needed: ALLOWED_GITHUB_USERS, BROKER_URL
openssl rand -hex 32 | tee /dev/stderr | npx wrangler secret put AGENT_SECRET   # master key, keep it private
npx wrangler deploy
```

## 3. Each person: open /setup
Open `https://lemida-relay.<your-subdomain>.workers.dev/setup`, sign in with GitHub, and copy the commands it shows.
Then run the agent (whenever you want Claude to reach Lemida):
```bash
pip install "mcp<2" httpx websockets
export RELAY_URL=wss://lemida-relay.<your-subdomain>.workers.dev/agent
export AGENT_SECRET=<personal secret from /setup>
export MOODLE_TOKEN=<your Lemida token>
python lemida_relay/agent.py
```

## 4. Add the connector in claude.ai
Settings -> Connectors -> Add custom connector, URL `https://lemida-relay.<your-subdomain>.workers.dev/mcp`.
Claude opens a GitHub sign-in; approve it as the allowed user.
