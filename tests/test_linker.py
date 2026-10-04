"""Cross-repo linker: which service is called, which endpoint on it, and — just as
important — what is reported when it cannot tell."""
import pytest

from repomap.linker import ServiceFacts, link, path_match


def ep(method, path, file="routes.py", line=1, handler="h"):
    return {"method": method, "path": path, "framework": "x", "handler": handler, "file": file,
            "line": line, "language": "python"}


def call(method, path, *, file="c.py", line=1, host_literal=None, host_envs=(), base_path_envs=(),
         hints=(), local=False, dynamic=False, channel="http", confidence=0.8):
    return {"file": file, "line": line, "method": method, "path": path, "host_literal": host_literal,
            "host_envs": list(host_envs), "base_path_envs": list(base_path_envs), "hints": list(hints),
            "local": local, "dynamic": dynamic, "channel": channel, "confidence": confidence,
            "evidence": [], "symbol": None}


def svc(name, endpoints=(), calls=(), **kw):
    return ServiceFacts(name=name, endpoints=list(endpoints), http_calls=list(calls), **kw)


def one_link(services, env=None):
    r = link(services, env)
    assert len(r.links) == 1, (r.links, r.unlinked)
    return r.links[0]


# ---------------------------------------------------------------------------
# which service?
# ---------------------------------------------------------------------------

def test_env_var_bound_in_a_manifest_names_the_service():
    web = svc("web", calls=[call("GET", "/quotas", host_envs=["API_BASE_URL"])])
    api = svc("billing-api", [ep("GET", "/quotas")])
    lk = one_link([web, api], {"API_BASE_URL": {"http://billing-api.prod.svc.cluster.local:8080"}})
    assert (lk.callee, lk.target_how) == ("billing-api", "manifest-env")
    assert lk.confidence >= 0.85


def test_release_prefixed_deployment_name_resolves():
    """A helm release names the Deployment `<release>-<service>`."""
    web = svc("web", calls=[call("GET", "/x", host_envs=["USER_AUTH_URL"])])
    auth = svc("user-auth-service", [ep("GET", "/x")])
    lk = one_link([web, auth], {"USER_AUTH_URL": {"unguard-user-auth-service"}})
    assert lk.callee == "user-auth-service"


def test_env_naming_convention_is_weaker_than_a_manifest():
    web = svc("web", calls=[call("GET", "/x", host_envs=["USER_AUTH_SERVICE_ADDRESS"])])
    auth = svc("user-auth-service", [ep("GET", "/x")])
    lk = one_link([web, auth])
    assert lk.target_how == "env-convention"
    bound = one_link([web, auth], {"USER_AUTH_SERVICE_ADDRESS": {"user-auth-service:8080"}})
    assert bound.confidence > lk.confidence


def test_literal_host_matches_a_member_or_its_alias():
    web = svc("web", calls=[call("GET", "/api/v1/chart", host_literal="analytics.example.com")])
    ss = svc("superset", [ep("GET", "/api/v1/chart")], aliases=("analytics",))
    assert one_link([web, ss]).callee == "superset"


def test_a_relative_url_is_same_origin_never_guessed_from_a_filename():
    """`LikeService.ts` calling `/ui/api/like` must not become a link to `like-service`."""
    web = svc("web", calls=[call("POST", "/ui/api/like/{}", hints=["LikeService"])])
    like = svc("like-service", [ep("POST", "/like/{}")])
    r = link([web, like])
    assert r.links == []
    assert [u.reason for u in r.unlinked] == ["same-origin"]


def test_a_host_variable_named_for_a_service_is_a_last_resort_guess():
    web = svc("web", calls=[call("GET", "/like", hints=["likeServiceUrl"])])
    like = svc("like-service", [ep("GET", "/like")])
    lk = one_link([web, like])
    assert lk.target_how == "lexical"
    assert lk.confidence < 0.6


def test_unmatched_host_is_reported_as_third_party():
    web = svc("web", calls=[call("POST", "/charge", host_literal="api.stripe.com")])
    r = link([web, svc("api", [ep("POST", "/charge")])])
    assert r.links == []
    assert [u.reason for u in r.unlinked] == ["target-unresolved"]


def test_a_public_domain_never_matches_a_member_by_its_first_label():
    """`api.stripe.com` is not the workspace's `api` service."""
    web = svc("web", calls=[call("POST", "/charge", host_literal="api.stripe.com")])
    r = link([web, svc("api", [ep("POST", "/charge")])])
    assert r.links == [] and [u.reason for u in r.unlinked] == ["target-unresolved"]


def test_a_declared_internal_domain_restores_first_label_matching():
    web = svc("web", calls=[call("POST", "/charge", host_literal="api.mycompany.com")])
    api = svc("api", [ep("POST", "/charge")])
    assert link([web, api]).links == []
    assert one_link_with_domains([web, api], ("mycompany.com",)).callee == "api"


def one_link_with_domains(services, domains):
    r = link(services, None, domains)
    assert len(r.links) == 1
    return r.links[0]


def test_two_equally_good_targets_are_reported_not_picked():
    web = svc("web", calls=[call("GET", "/x", host_envs=["BACKEND_URL"])])
    a, b = svc("backend-a", [ep("GET", "/x")]), svc("backend-b", [ep("GET", "/x")])
    r = link([web, a, b], {"BACKEND_URL": {"backend-a", "backend-b"}})
    assert r.links == []
    assert [u.reason for u in r.unlinked] == ["ambiguous-target"]


# ---------------------------------------------------------------------------
# which endpoint?
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("call_path,ep_path,expected", [
    ("/a/{}/b", "/a/{}/b", "exact"),
    ("/a/1", "/a/{}", "exact"),                    # a param route accepts a literal segment
    ("/api/like", "/like", "suffix"),             # client carries a prefix the server did not declare
    ("/post", "/timeline/post", "suffix"),        # server declared a prefix the client did not state
    ("/files/{}/x/y", "/files/{**}", "catch-all"),
    ("/api/anything", "/{}", None),                # `/{}` is a suffix of everything — not evidence
    ("/a/b", "/c/d", None),
])
def test_path_match_kinds(call_path, ep_path, expected):
    m = path_match(call_path, ep_path)
    assert (m[1] if m else None) == expected


def test_method_mismatch_is_its_own_reason():
    web = svc("web", calls=[call("DELETE", "/quotas", host_envs=["API_URL"])])
    api = svc("api", [ep("GET", "/quotas"), ep("POST", "/quotas")])
    r = link([web, api], {"API_URL": {"api"}})
    assert [u.reason for u in r.unlinked] == ["method-mismatch"]


def test_an_all_route_accepts_any_method():
    web = svc("web", calls=[call("GET", "/timeline", host_envs=["MB_URL"])])
    mb = svc("mb", [ep("ALL", "/timeline")])
    assert one_link([web, mb], {"MB_URL": {"mb"}}).endpoint_method == "ALL"


def test_client_base_path_from_a_manifest_composes_with_the_call():
    web = svc("web", calls=[call("POST", "/add/{}", host_envs=["MEMBERSHIP_URL"],
                                 base_path_envs=["MEMBERSHIP_BASE_PATH"])])
    ms = svc("membership", [ep("POST", "/membership-service/add/{}")])
    lk = one_link([web, ms], {"MEMBERSHIP_URL": {"membership"}, "MEMBERSHIP_BASE_PATH": {"/membership-service"}})
    assert lk.match == "exact" and lk.effective_path == "/membership-service/add/{}"
    assert lk.confidence > 0.9


def test_a_path_that_matches_nothing_is_reported_with_the_target():
    web = svc("web", calls=[call("GET", "/api/reports/legacy-export", host_envs=["API_URL"])])
    api = svc("api", [ep("GET", "/api/quotas")])
    r = link([web, api], {"API_URL": {"api"}})
    u = r.unlinked[0]
    assert u.reason == "no-matching-endpoint" and "api" in u.detail


def test_more_specific_endpoint_wins_over_catch_all():
    web = svc("web", calls=[call("GET", "/files/a", host_envs=["S_URL"])])
    s = svc("s", [ep("GET", "/files/{**}", line=1), ep("GET", "/files/a", line=2)])
    lk = one_link([web, s], {"S_URL": {"s"}})
    assert (lk.callee_line, lk.match) == (2, "exact")


# ---------------------------------------------------------------------------
# what cannot be linked is accounted for
# ---------------------------------------------------------------------------

def test_target_in_an_unanalyzed_tier_is_reported_not_dropped():
    web = svc("web", calls=[call("GET", "/x", host_envs=["POC_URL"])])
    poc = svc("poc", [], tier="experimental", analyzed=False)
    r = link([web, poc], {"POC_URL": {"poc"}})
    assert [(u.reason, "experimental" in u.detail) for u in r.unlinked] == [("target-not-analyzed", True)]


def test_calls_made_by_an_unanalyzed_member_are_not_invented():
    poc = svc("poc", calls=[call("GET", "/x", host_envs=["API_URL"])], analyzed=False)
    assert link([poc, svc("api", [ep("GET", "/x")])], {"API_URL": {"api"}}).stats()["http_calls"] == 0


def test_dynamic_and_non_http_channels_have_reasons():
    web = svc("web", calls=[
        call("GET", None, dynamic=True),
        call(None, None, channel="websocket", host_literal="live.example.com", line=2),
        call(None, None, channel="supabase-realtime", line=3)])
    r = link([web])
    assert sorted(u.reason for u in r.unlinked) == ["channel-not-modeled", "channel-not-modeled", "dynamic-target"]


def test_target_without_extractable_endpoints_says_so():
    web = svc("web", calls=[call("GET", "/ads", host_envs=["AD_URL"])])
    ad = svc("ad", [], languages={"csharp": 12})
    r = link([web, ad], {"AD_URL": {"ad"}})
    assert r.unlinked[0].reason == "target-has-no-endpoints" and "csharp" in r.unlinked[0].detail


def test_calls_to_its_own_routes_are_intra_not_cross_repo():
    rag = svc("rag", [ep("POST", "/classify")],
              calls=[call("POST", "/classify", local=True, host_literal="localhost")])
    r = link([rag, svc("other")])
    assert (len(r.links), len(r.intra)) == (0, 1)


# ---------------------------------------------------------------------------
# edges, ranking, and unreached endpoints
# ---------------------------------------------------------------------------

def test_edges_aggregate_links_and_unreached_lists_unused_routes():
    web = svc("web", calls=[call("GET", "/a", host_envs=["API_URL"], line=1),
                            call("GET", "/b", host_envs=["API_URL"], line=2)])
    api = svc("api", [ep("GET", "/a"), ep("GET", "/b"), ep("GET", "/c", line=9)])
    r = link([web, api], {"API_URL": {"api"}})
    assert [(e["caller"], e["callee"], e["links"]) for e in r.edges] == [("web", "api", 2)]
    assert [e["path"] for e in r.unreached["api"]] == ["/c"]


def test_stats_account_for_every_call():
    web = svc("web", calls=[call("GET", "/a", host_envs=["API_URL"]), call("GET", None, dynamic=True, line=2)])
    r = link([web, svc("api", [ep("GET", "/a")])], {"API_URL": {"api"}})
    s = r.stats()
    assert s["http_calls"] == s["linked"] + s["intra_repo"] + s["unlinked"] == 2


def test_a_wildcard_only_path_links_once_a_base_path_gives_it_a_literal():
    """`GET /{}` is unmatchable alone, but under a bound base path it is `/membership-service/{}`."""
    web = svc("web", calls=[call("GET", "/{}", host_envs=["MS_URL"], base_path_envs=["MS_BASE"])])
    ms = svc("membership", [ep("GET", "/membership-service/{}")])
    env = {"MS_URL": {"membership"}, "MS_BASE": {"/membership-service"}}
    assert one_link([web, ms], env).effective_path == "/membership-service/{}"
    unbound = link([web, ms], {"MS_URL": {"membership"}})
    assert [u.reason for u in unbound.unlinked] == ["dynamic-target"]
