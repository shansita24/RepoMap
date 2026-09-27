"""`templates.py` internals — the correlation between a Jinja template's
`{{ x | safe }}` and the Python `render_template(...)` call that renders it.
"""
from __future__ import annotations

from repomap.model import Assign, Call
from repomap.templates import _renders, _traces_to_source
from repomap.catalog import Catalog


def _call(file: str, line: int, template: str, caller: str = "index") -> Call:
    return Call(file=file, language="python", callee_expr="render_template",
               callee_name="render_template", line=line, caller=caller,
               args=[repr(template)]).finalize()


def test_renders_requires_the_calling_file_to_be_an_ancestor_of_the_template():
    # reproduces a real cross-app false correlation found comparing repomap
    # against a manual review: a repo with several independent apps (one
    # per subdirectory) commonly has more than one templates/index.html
    # sharing the exact same filename. A basename-only match let an
    # unrelated app's own render_template("index.html") call get picked up
    # as "the" renderer of a *different* app's same-named template.
    same_app = _call("appA/app.py", 10, "index.html")
    other_app = _call("appB/app.py", 9, "index.html")
    assert _renders(same_app, "appA/templates/index.html") is True
    assert _renders(other_app, "appA/templates/index.html") is False


def test_renders_still_matches_a_nested_caller_under_the_app_root():
    # a render_template() call from a blueprint/routes module nested under
    # the app's own root directory must still correlate -- the ancestor
    # check, not an exact-directory check, is what makes this work.
    nested = _call("appA/blueprints/routes.py", 4, "index.html")
    assert _renders(nested, "appA/templates/index.html") is True


def test_renders_rejects_a_different_template_name_entirely():
    call = _call("appA/app.py", 10, "other.html")
    assert _renders(call, "appA/templates/index.html") is False


def test_traces_to_source_follows_a_two_hop_same_function_chain():
    cat = Catalog()
    assigns = {
        "ask": [
            Assign(file="app.py", language="python", func="ask",
                  target="user_input", rhs="request.form['message']",
                  line=1, rhs_names=["request"]).finalize(),
            Assign(file="app.py", language="python", func="ask",
                  target="response", rhs="generate_response(user_input)",
                  line=2, rhs_names=["generate_response", "user_input"],
                  rhs_call="generate_response").finalize(),
        ],
    }
    found = _traces_to_source("response + flag_message", assigns, "ask", cat, "python", 3)
    assert found is not None
    assert "request.form" in found


def test_traces_to_source_gives_up_past_the_hop_limit():
    cat = Catalog()
    # a 3-hop chain with only 1 hop of budget must not be traced
    assigns = {
        "ask": [
            Assign(file="app.py", language="python", func="ask",
                  target="a", rhs="request.args['x']", line=1).finalize(),
            Assign(file="app.py", language="python", func="ask",
                  target="b", rhs="a", line=2).finalize(),
            Assign(file="app.py", language="python", func="ask",
                  target="c", rhs="b", line=3).finalize(),
        ],
    }
    assert _traces_to_source("c", assigns, "ask", cat, "python", 1) is None
    assert _traces_to_source("c", assigns, "ask", cat, "python", 3) is not None
