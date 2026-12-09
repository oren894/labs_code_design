# Lemida MCP (Bar-Ilan, Moodle)

A read-only MCP server that lets Claude Code list courses and assignments from Lemida.

## Run locally

```bash
pip install "mcp<2" httpx
export MOODLE_TOKEN='<token>'   # never commit this
python lemida_mcp/server.py --check   # prints your name if the token works
```

## Getting the token
Logged into Lemida in the browser, open

    https://lemida.biu.ac.il/admin/tool/mobile/launch.php?service=moodle_mobile_app&passport=123&urlscheme=moodlemobile

with DevTools -> Network open. Copy the value after `token=` in the cancelled request.
Treat it like a password; it gives access to your account.

## Connect to Claude Code
```bash
claude mcp add lemida -e MOODLE_TOKEN="$MOODLE_TOKEN" -- python /path/to/lemida_mcp/server.py
```
