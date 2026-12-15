from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool(annotations={"readOnlyHint": True})
def note_count(folder: str) -> int:
    """How many notes the folder holds."""
    return store.execute("SELECT count(*) FROM notes WHERE folder = ?", (folder,)).fetchone()[0]
