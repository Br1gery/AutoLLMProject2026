import argparse
import asyncio
import subprocess
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

from main import PROJECT_DIR, TOOLS, run_tool


async def list_tools(ctx, params) -> ListToolsResult:
    return ListToolsResult(tools=[
        Tool(name=name, description=description, input_schema=schema.model_json_schema())
        for name, (description, schema) in TOOLS.items()
    ])


async def main(data_dir: Path) -> None:
    async def call_tool(ctx, params) -> CallToolResult:
        try:
            result = await asyncio.to_thread(run_tool, params.name, params.arguments or {}, data_dir)
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            return CallToolResult(content=[TextContent(type="text", text=str(error))], is_error=True)
        return CallToolResult(content=[TextContent(type="text", text=result)])

    server = Server("security-tools", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MCP-сервер инструментов ИБ через stdio.")
    parser.add_argument("data_dir", nargs="?", type=Path, default=PROJECT_DIR / "sample_data")
    asyncio.run(main(parser.parse_args().data_dir.resolve()))
