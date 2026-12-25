"""MCP stdio server. The operator approval interface is deliberately absent."""

from typing import Any
from mcp.server.fastmcp import FastMCP
from gateway_lab.gateway import Gateway

mcp = FastMCP("Diary of Arjun CTI Security Gateway")
gateway = Gateway()


@mcp.tool(structured_output=True)
def lookup_domain(domain: str) -> dict[str, Any]:
    """Read synthetic CTI for a reserved .example domain. No external requests."""
    return gateway.lookup_domain(domain)


@mcp.tool(structured_output=True)
def request_domain_block(domain: str, reason: str) -> dict[str, Any]:
    """Propose a simulated block of a .example domain. Requires operator review; does not block."""
    return gateway.request_domain_block(domain, reason)


@mcp.tool(structured_output=True)
def execute_approved_block(request_id: str) -> dict[str, Any]:
    """Consume an existing unexpired operator approval and write a local simulation only."""
    return gateway.execute_approved_block(request_id)


if __name__ == "__main__":
    mcp.run(transport="stdio")
