def find_projects(session, org_id=None, name=None):
    q = session.query(Project)
    if org_id is not None:
        q = q.filter(Project.org_id == org_id)
    if name:
        q = q.filter(Project.name == name)
    return q.all()
