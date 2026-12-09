"""Local agent: connects OUT to the relay Worker and runs Lemida tool calls on this computer.

Env:
  RELAY_URL     e.g. wss://lemida-relay.<you>.workers.dev/agent
  AGENT_SECRET  same value as the Worker secret AGENT_SECRET
  MOODLE_TOKEN  your Lemida token (stays on this computer; the Worker never sees it)
"""
import asyncio
import json
import os
import sys

import websockets

sys.path.insert(0, next(p for p in (os.path.join(os.path.dirname(__file__), "..", "lemida_mcp"), os.path.join(os.path.dirname(__file__), "lemida_mcp")) if os.path.isdir(p)))
import server  # noqa: E402

RELAY_URL = os.environ["RELAY_URL"]
AGENT_SECRET = os.environ["AGENT_SECRET"]


async def tool_defs():
    return [
        {"name": t.name, "description": t.description or "", "inputSchema": t.inputSchema}
        for t in await server.mcp.list_tools()
    ]


async def run_tool(name: str, args: dict) -> dict:
    try:
        out = await server.mcp.call_tool(name, args)
        blocks = out[0] if isinstance(out, tuple) else out
        text = "\n".join(getattr(b, "text", str(b)) for b in blocks)
        return {"text": text, "isError": False}
    except Exception as e:  # report to Claude instead of crashing the agent
        return {"text": f"{type(e).__name__}: {e}", "isError": True}


async def session():
    async with websockets.connect(
        RELAY_URL, additional_headers={"Authorization": f"Bearer {AGENT_SECRET}"}
    ) as ws:
        await ws.send(json.dumps({"type": "hello", "tools": await tool_defs()}))
        print("connected to relay", flush=True)
        async for raw in ws:
            msg = json.loads(raw)
            if msg.get("type") == "call":
                result = await run_tool(msg["name"], msg.get("args") or {})
                await ws.send(json.dumps({"type": "result", "id": msg["id"], **result}))


async def main():
    delay = 1
    while True:
        try:
            await session()
            delay = 1
        except Exception as e:
            print(f"disconnected ({type(e).__name__}); retrying in {delay}s", flush=True)
        await asyncio.sleep(delay)
        delay = min(delay * 2, 30)


if __name__ == "__main__":
    asyncio.run(main())
