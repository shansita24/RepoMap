"""The web API."""
from flask import Flask, abort, g, jsonify, request

from app.auth.permissions import can_edit_document, can_view_document
from app.db import run_query
from app.repositories.invoices import list_invoices, list_invoices_for_tenant

app = Flask(__name__)


@app.before_request
def authenticate():
    token = request.headers.get("Authorization", "")
    rows = run_query("SELECT user_id, tenant_id FROM sessions WHERE token = %s", (token.removeprefix("Bearer "),))
    if not rows:
        abort(401)
    g.user_id, g.tenant_id = rows[0]


@app.get("/api/documents/<int:workspace_id>/<int:doc_id>")
def get_document(workspace_id: int, doc_id: int):
    if not can_view_document(g.user_id, workspace_id):
        abort(403)
    return jsonify(run_query("SELECT id, body FROM documents WHERE id = %s AND workspace_id = %s", (doc_id, workspace_id)))


@app.put("/api/documents/<int:workspace_id>/<int:doc_id>")
def put_document(workspace_id: int, doc_id: int):
    if not can_edit_document(g.user_id, workspace_id):
        abort(403)
    run_query("UPDATE documents SET body = %s WHERE id = %s AND workspace_id = %s",
              (request.get_json()["body"], doc_id, workspace_id))
    return "", 204


@app.get("/api/invoices")
def invoices():
    return jsonify(list_invoices(tenant_id=request.args.get("tenant_id", type=int), status=request.args.get("status")))


@app.get("/api/my/invoices")
def my_invoices():
    return jsonify(list_invoices_for_tenant(g.tenant_id, status=request.args.get("status")))
