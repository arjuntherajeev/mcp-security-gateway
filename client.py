"""Deterministic MCP test client: no cloud model or Ollama needed."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from datetime import timedelta

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def run(args):
    root = Path(__file__).resolve().parent
    state = os.environ.get("DOA_GATEWAY_STATE_DIR")
    params = StdioServerParameters(
        command=sys.executable, args=[str(root / "serve.py")], cwd=str(root),
        env={"DOA_GATEWAY_STATE_DIR": state} if state else None,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as session:
            await session.initialize()
            if args.operation == "list":
                tools = await session.list_tools()
                print(json.dumps([{"name": tool.name, "description": tool.description} for tool in tools.tools], indent=2))
                return 0
            tool, arguments = {
                "lookup": ("lookup_domain", {"domain": getattr(args, "domain", None)}),
                "request": ("request_domain_block", {"domain": getattr(args, "domain", None), "reason": getattr(args, "reason", None)}),
                "execute": ("execute_approved_block", {"request_id": getattr(args, "request_id", None)}),
            }[args.operation]
            result = await session.call_tool(tool, arguments)
            if result.isError:
                print(json.dumps(result.model_dump(mode="json", exclude_none=True), indent=2))
                return 1
            body = result.structuredContent
            if body is None:
                texts = [item.text for item in result.content if item.type == "text"]
                if len(texts) != 1:
                    print(json.dumps(result.model_dump(mode="json", exclude_none=True), indent=2))
                    return 1
                try:
                    body = json.loads(texts[0])
                except ValueError:
                    print(json.dumps(result.model_dump(mode="json", exclude_none=True), indent=2))
                    return 1
            # SDKs can wrap scalar/non-model structured results under "result".
            if isinstance(body, dict) and "status" not in body and isinstance(body.get("result"), dict):
                body = body["result"]
            if not isinstance(body, dict) or "status" not in body:
                print(json.dumps(body, indent=2))
                return 1
            print(json.dumps(body, indent=2))
            return 0


def main():
    parser = argparse.ArgumentParser(description="MCP transport smoke-test client")
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("list")
    lookup = sub.add_parser("lookup")
    lookup.add_argument("domain")
    request = sub.add_parser("request")
    request.add_argument("domain")
    request.add_argument("reason")
    execute = sub.add_parser("execute")
    execute.add_argument("request_id")
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
