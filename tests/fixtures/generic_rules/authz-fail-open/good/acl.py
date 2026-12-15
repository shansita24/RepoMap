def has_access(user, project):
    try:
        return project.members[user.id] in ("admin", "writer")
    except KeyError:
        return False
