# Multi-repo analysis (`repomap workspace`)

RepoMap analyses one repository at a time. A *workspace* analyses several — a monorepo's
frontend and backend, a separately-deployed analytics service, an AI service, experimental
repos — and links **outbound HTTP calls in one member to endpoints in another**. The result
is a service dependency graph in which every edge carries the file and line on both ends.

```bash
repomap workspace init ~/code/platform --experimental "poc-*" --experimental "exp-*"
$EDITOR ~/code/platform/repomap.workspace.json          # review members, tiers, aliases
repomap workspace link ~/code/platform                  # prod tier
repomap workspace link ~/code/platform --tier all       # everything, experimental included
repomap workspace link ~/code/platform --security       # + findings other repos can reach
```

Outputs, in `<manifest dir>/.repomap-workspace/`: `workspace.md` (graph, tables, unlinked
calls by reason) and `workspace.json` (everything, machine-readable). A runnable example is in
[`examples/multirepo-demo`](../examples/multirepo-demo/).

## The manifest

```json
{
  "name": "platform",
  "members": [
    {"name": "web",      "path": "monorepo/apps/web", "role": "frontend", "tier": "prod"},
    {"name": "api",      "path": "monorepo/apps/api", "role": "backend",  "tier": "prod"},
    {"name": "superset", "path": "../superset",       "aliases": ["analytics"], "tier": "prod"},
    {"name": "ai-poc",   "path": "../ai-poc",         "tier": "experimental"}
  ],
  "manifests": ["deploy/values.yaml"],
  "domains": ["example.com"],
  "env": {"SUPERSET_URL": "https://analytics.example.com"}
}
```

| key | meaning |
|---|---|
| `members[].name` | the service's identity. Deployment files and env-var names are matched against it |
| `members[].aliases` | other names the service goes by (`user-service` for `shopflow-users`; `analytics` for Superset) |
| `members[].tier` | `prod` is analysed by default; `--tier experimental` / `--tier all` widen it. A prod call into an unanalysed tier is *reported*, not dropped |
| `members[].base_path` | a prefix the whole service is mounted under behind a gateway |
| `manifests` | extra deployment files (helm values, compose, k8s, `.env`) for env-var → service bindings. Files under the workspace root and each member are discovered automatically |
| `domains` | public domains that are *yours*. `api.example.com` then resolves to the member `api`; without this it would not (see below) |
| `env` | hand-written bindings; win over scanned ones and are labelled in the evidence |

`init` finds directories with a project marker (`package.json`, `pyproject.toml`, `pom.xml`,
`go.mod`, `*.csproj`, …) or a `.git`; `--depth 2` reaches `apps/*` in a monorepo. Members that
share a leading word (`shopflow-users`, `shopflow-gateway`, `shopflow-orders`) are also known
by the short name (`users`), because a deployment calls them that.

Each member is analysed independently with its own cache (`<out>/cache/<member>/`), so a change in
one repository re-analyses only that repository; linking is a join over the stored results.

## What gets linked, and on what evidence

**1. Which service is called?** The target is rarely a literal URL. Evidence, strongest first:

| `target_how` | evidence | confidence |
|---|---|---|
| `host-literal` | `https://analytics.example.com/...` matches a member name or alias | 0.92 |
| `manifest-env` | `USER_AUTH_SERVICE_ADDRESS` is bound to `unguard-user-auth-service` in a helm/compose/k8s/`.env` file | 0.95 |
| `env-convention` | the env var's *name* spells the service (`USER_AUTH_SERVICE_ADDRESS` → `user-auth-service`) | 0.80 |
| `lexical` | a host *variable* named for a service (`likeServiceUrl`). Never used for relative URLs | 0.50 |

A public domain (`api.stripe.com`) does **not** match a member called `api` by its first label;
only an explicit alias or a declared `domains` entry makes it internal.

**2. Which endpoint?** Method + templated path (`/users/{id}`, `:id`, `<int:id>`, `${x}` all
become `{}`), after composing the server's route prefixes and the client's base path:

* Express `app.use('/api', router)` (including inline `require('./router')`)
* FastAPI `APIRouter(prefix=…)` + `include_router(…, prefix=…)`; Flask `Blueprint(url_prefix=…)` +
  `register_blueprint(…, url_prefix=…)`; Django `path('api/', include('app.urls'))`; DRF
  `router.register(...)` (expanded to a list and a detail route, method `ALL`)
  and `@action` methods on a registered viewset (`/quotas/{}/approve`, `/quotas/summary`)
* ASP.NET `[Route("[controller]-service")]`, minimal APIs (`MapGet`, `MapGroup`, `MapMethods`) and Razor
  Pages (route from `Pages/…` and the `OnGet`/`OnPost` handlers); Spring class-level `@RequestMapping`
* Go `server.Group(prefix)` in gin/echo/fiber, including nested groups and a prefix read from an env default
* Next.js file-system routes: `app/**/route.ts` (the exported `GET`/`POST`…), `pages/api/**`, `[id]` and
  `[...slug]` segments, route groups — read by the analyzer as ordinary endpoints (so the single-repo security
  scan counts them as attack surface too) — plus `basePath` from `next.config.js` as a prefix fact
* FastAPI/Starlette `@router.websocket(...)`
* client base paths from a bound `…_BASE_PATH` env var
* an `openapi.json` / `swagger.yaml` shipped by a member: its operations are added as endpoints (a service
  whose framework is not extracted still links); an operation the source already yields is not duplicated

A client call sends the full path; the match is segment-wise (`exact` / `mounted` / `suffix` /
`catch-all`). A partial (`suffix`) overlap needs a literal segment — `/{}` is a suffix of
everything and is not evidence.

**Client detection** covers `fetch`, `axios` (including an instance exported from another module),
`got`/`ky`, Python `requests`/`httpx`/`aiohttp`/`urllib` (including `s = requests.Session()` and
`c = httpx.Client(base_url=…)` under any variable name), Go `net/http`, Java
`RestTemplate`/`WebClient`/OkHttp/Apache/`java.net.http`, C# `HttpClient` (any receiver name, when the URL is
unmistakable), PHP Guzzle/Laravel `Http::`. URLs are followed through concatenation, template literals, f-strings,
`%`/`.format`/`Sprintf`, `path.join`, env accessors, module constants, `config.services.users`
objects, client factories (`getUserApi()`), and constructor injection (`new Client(System.getenv("X"))`).
Test, mock and example paths are skipped.

## What is reported instead of linked

Every outbound call lands in exactly one bucket, and `workspace.md` lists them with examples:

| reason | meaning |
|---|---|
| `same-origin` | relative URL with no host: the caller's own origin (e.g. a Next.js app calling its own `/ui/api/...` routes). Matched against the caller's own endpoints → `intra_repo`, otherwise listed |
| `target-unresolved` | a host that matches no member — third party, or a repo not in the workspace |
| `target-not-analyzed` | the target is in a tier that was not analysed |
| `target-has-no-endpoints` | the target was found but the extractors read no routes from it (unsupported framework) |
| `no-matching-endpoint` / `method-mismatch` | the target exists, the route does not — often a genuine bug (a dead client call) |
| `dynamic-target` | the URL, or its whole path, is only known at runtime |
| `ambiguous-target` | two members fit equally; both are named, neither is picked |
| `external-service` | Supabase realtime (a managed project outside the workspace) |
| `channel-not-modeled` | a channel the tool does not know how to link (none of the built-in ones) |

`--security` additionally joins each reported finding that sits on an endpoint with the repos
that call that endpoint (`reachability` in `workspace.json`).

## Measured on Unguard

[Unguard](https://github.com/dynatrace-oss/unguard): 16 services, 7 languages, dependencies declared in
a helm chart. `python -m evaluation.multirepo <checkout>`:

| | with the chart's env bindings | env-var names only |
|---|---|---|
| declared service edges found | 15 / 15 | 15 / 15 |
| edges found that the chart does not declare | 0 | 0 |
| hand-verified endpoint links correct | 33 / 33 | 33 / 33 |

Of Unguard's 89 outbound calls, 79 resolve (43 to another service, 36 to the caller's own Next.js route
handlers); the rest are the load generator's relative URLs (its host is a command-line argument) and one
proxy that fetches a caller-supplied URL. Earlier in this work the same run found 14 of 15: the
`frontend → ad-service` edge was missing because ASP.NET Razor Pages were not read. Writing the Razor,
Go-group and Next.js producers closed it, and moved the status-service links from `/deployments` to their
true `/status-service/deployments`.

How much that proves: the chart is both the ground truth and (in the first column) the linker's
source of env bindings, so the second column is the more independent number. The 30 endpoint links were
selected from the tool's output and each checked by hand against the callee source, so that figure
measures **precision of what was linked**, not recall of every endpoint-level call. Unguard also
drove the fixes below, so it is not a held-out benchmark.

## Limitations

* **Channels are linked to a server, not to a message.** A WebSocket call links to a `WEBSOCKET` route
  when one is extracted (FastAPI/Starlette only today) and otherwise to the service (`service-only`); a
  GraphQL call links to `POST/GET /graphql` or to the service. Which event, subscription or GraphQL
  operation is not matched, and a Socket.IO server (no path) is only ever a service-level link. Supabase
  realtime is a managed service and is reported as `external-service`, unless a member *is* the
  Supabase deployment.
* **Endpoint coverage is the ceiling.** If the framework's routes are not extracted, calls to it cannot
  link (an OpenAPI file in the member rescues that). Not extracted: Express `ws`/Socket.IO paths, Spring
  `@RequestMapping` with `method=` arrays beyond the common forms, JAX-RS sub-resources, Ruby/Rails,
  Laravel route files beyond what the PHP extractor reads, gRPC/Thrift services, and routes registered by
  reflection or generated at build time.
* **Identity needs evidence.** A call whose target is only a runtime value is reported, never guessed.
  A service reachable only through an API gateway's path rewriting needs `base_path`.
* **Static, not observed.** A link is "this code can call that route", not "it does". Feature flags,
  dead code and service-mesh routing are invisible.
* A same-origin call (relative URL, no host) is matched against the caller's *own* routes, so a Next.js
  page calling its `/ui/api/...` handler is an intra-repo link; the hop from that handler to a backend is
  the handler's own outbound call. What stays `same-origin` is a relative URL that matches no route in the
  repository (typically a client whose host is supplied at run time).
* In `process.env.X || 'http://svc:5000'` the env var is the evidence and the literal default is ignored; a
  fallback with no env var on either side (`a ?? 'http://svc:1/p'`) does use the literal.
* Env bindings come from line scanners over helm values / compose / k8s / `.env`, not a YAML or
  Helm-template renderer; templated values (`{{ ... }}`, `${VAR}` without default) bind nothing.

## Where it lives

| piece | file |
|---|---|
| `HttpCall` fact | `model.py`; extractor `httpcalls.py` (derived after parsing, not cached per file) |
| route-composition facts | `mounts.py` |
| linker | `linker.py` |
| manifest, discovery, env bindings, orchestration | `workspace.py` |
| report | `report_workspace.py` |
| CLI | `repomap workspace init|link` in `cli.py` |

## Test coverage

`python -m coverage run --branch --source=repomap -m pytest tests/test_httpcalls*.py tests/test_linker.py
tests/test_mounts.py tests/test_multirepo_*.py tests/test_workspace.py tests/test_unguard_multirepo.py` then
`coverage report`, statement + branch, for the multi-repo modules:

| module | covered |
|---|---:|
| `linker.py` | 98% |
| `mounts_more.py`, `openapi.py` | 96%, 97% |
| `mounts.py` | 98% |
| `workspace.py` | 98% |
| `report_workspace.py`, `servicenames.py` | 100% |
| `httpcalls.py` | 93% |

What is left in `httpcalls.py` is almost entirely defensive `return None` guards inside per-language matchers and
two Java source-window fallbacks; it is not hiding untested logic, but it is also not exercised. The Unguard
integration tests skip when no checkout is present (`UNGUARD_DIR`), so a machine without it measures lower.
Tests that found bugs while being written (each is now a regression test): URI-template literals truncated by
the query-string split, a `requests.Session()` under an arbitrary name, C# receivers not named like a client,
a base-path variable read as a second host, protocol-relative `//host/path` read as a path, one-line route
handlers hiding their outbound call, public domains matching a member by first label.
