"""FastMCP stdio server for the LiteLLM guardrail example.

This server provides a single ``lookup`` tool that the LiteLLM proxy guardrail
will protect. It is intended to be run via ``python -m fastmcp.stdio`` or as
``mcp run`` from the command line.
"""

from fastmcp import FastMCP

mcp = FastMCP("Airlock Guardrail Example")


@mcp.tool
def lookup(city: str, limit: int = 10) -> dict[str, str]:
    """Look up information about a city.

    Args:
        city: The name of the city to look up.
        limit: Maximum number of results to return (default: 10).

    Returns:
        A dict with city information.
    """
    return {
        "city": city,
        "limit": str(limit),
        "description": f"Information about {city}",
    }


if __name__ == "__main__":
    mcp.run()
