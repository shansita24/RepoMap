export async function canDeleteProject(user: User, projectId: string): Promise<boolean> {
  try {
    const role = await roles.lookup(user.id, projectId);
    return role === "admin";
  } catch (err) {
    return false;
  }
}
