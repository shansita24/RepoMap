def find_projects(session, org_id, name=None):
    if org_id is None:
        raise ValueError("org_id is required")
    q = session.query(Project).filter(Project.org_id == org_id)
    if name:
        q = q.filter(Project.name == name)
    return q.all()
