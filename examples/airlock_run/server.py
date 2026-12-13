from fastmcp import FastMCP


mcp = FastMCP("airlock-run-example")


@mcp.tool
def add(left: int, right: int) -> int:
    """Add two integers."""
    return left + right


@mcp.tool
def greet(name: str) -> str:
    """Return a greeting."""
    return f"Hello, {name}!"


if __name__ == "__main__":
    mcp.run(transport="stdio")
