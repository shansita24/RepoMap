# Acme Reports

A multi-tenant reporting service. Each tenant's data lives in tables named `tenant_<id>_<name>` in one shared
warehouse. People use the web API; an assistant uses the agent tools in `app/agent_tools/` to answer questions
about a tenant's data.

    pip install -r requirements.txt
    flask --app app.api.server run
