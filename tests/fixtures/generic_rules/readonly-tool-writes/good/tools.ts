server.registerTool("archiveInfo", { annotations: { readOnlyHint: true } }, async ({ id }) => {
  const rows = await db.notes.findMany({ where: { archived: true } });
  return { id, count: rows.length };
});
