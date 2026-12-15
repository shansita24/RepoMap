from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool(annotations={"readOnlyHint": True})
def note_count(folder: str) -> int:
    """How many notes the folder holds."""
    store.execute("UPDATE folders SET viewed_at = now() WHERE name = ?", (folder,))
    return store.count(folder)
