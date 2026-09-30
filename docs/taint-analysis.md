# Taint / data-flow engine (`taint.py`)

Static, deterministic, **conservative**. Answers: *does user-controlled data
reach a dangerous sink, and is there a sanitiser on the way?*

## Model

- Per function (`function`/`method`/`constructor` symbols) **plus one synthetic
  `<module>:<file>` pseudo-function** per file (catches inline / anonymous
  handlers such as Express `app.get("/x", (req,res)=>{…})`).
- Each function owns its `Assign[]` and `Call[]` from the IR.
- **Tainted set** = identifiers known to carry attacker-influenced data, each
  tagged with its source category and the `DataFlowStep[]` that got it there.

## Algorithm

1. **Seed**
   - Endpoint-handler parameters → tainted (`source_category = http-request`).
   - Any `Assign` whose `rhs` matches a **source** pattern → `target` tainted.
2. **Propagate** — fixpoint over the function's assignments (bounded to
   `len(assigns)+1` iterations): `y = expr` taints `y` if `expr` references a
   tainted identifier or matches a source. Steps are de-duplicated by
   `(file,line,kind)`.
3. **Sanitiser** — if the RHS (or `rhs_call`) matches a **sanitizer** pattern the
   value is still tracked but its taint record is flagged `sanitized`; any path
   through it is `sanitized=True` (down-weighted / suppressed, **never dropped**).
   Sanitisers applied at the call site (`execute("… ?", (int(x),))`) are detected
   on the sink's arguments too.
4. **Sink** — a `Call` whose `callee_expr` matches a **sink** pattern and whose
   argument text references a tainted identifier (or is itself a source) →
   `DataFlowPath` `[source … assign … sink]`.
5. **Inter-procedural** (≤ `max_hops`, default 3) — a tainted argument passed to a
   **`resolved`** call is mapped **positionally** to the callee's parameter and
   the callee is re-analysed with that seed. `visiting` set prevents recursion.

## Certainty

| value | when |
|---|---|
| `likely` | intra-procedural, connected by real assignments starting at a source/param |
| `possible` | inter-procedural, or only the sink-arg name matched, or a "dynamically built SQL string" with no proven source |
| `proven` | reserved — the engine never emits it |

## JS/TS call graph and taint budget (v0.23)

Measured on a 5,700-file Express/React monorepo: only **15%** of internal calls
resolved, which capped every cross-file flow. Three causes, three fixes:

1. **Namespace objects had no symbols.** The dominant data-layer idiom is
   `const Workspace = { get: async function(){…}, del(x){…} }`; the extractor
   only saw `function`/`class`, so `Workspace.get(...)` had no target
   (`models/workspace.js` had 2 symbols). `treesitter._js_shapes` now emits the
   module-level object as a `namespace` symbol and its function-valued members as
   `methods` (`Workspace.get`), plus `X.prototype.m = function`, `exports.f = function`
   and `#private` methods. Local (function-scoped) objects are deliberately not
   namespaces. `require`/`import` now record the names they bind.
2. **`this.m()` and builtins.** `graph.py` resolves `this.m()` to the enclosing
   class/namespace's `m` in the same file (never guessed across inheritance), and marks
   runtime builtins (`console.*`, `JSON.*`, `Object.*`, `Array` prototype methods, `fetch`,
   `require`…) as `external` — *after* every repo symbol has been tried, so a repo-defined
   `fetch` still wins. They were inflating "unresolved" and hiding the real gap.
3. **The taint budget was global and silent.** A single 8,000-visit cap meant that once
   calls resolved better, early files consumed it and every flow in later directories
   vanished without a warning. It is now a **per-root** budget (400) with a high global
   safety net, and `taint_stats` reports `visits`, `truncated` (which cap fired) and
   `skipped_large_functions`, so a capped analysis is visible.

Result on that repo: internal call resolution 15% -> 43%, symbols +21%, taint paths
80 -> 261, no truncation. The catalog was tightened in the same change because the
richer graph exposed latent imprecision: `path.extname/normalize/basename` are no longer
path-traversal sinks (`Path` is case-sensitive; JS gets explicit `path.join/resolve`), and
`.write` on `res`/`response`/`socket`/`stdout`/loggers is no longer a file write.

## Precision fixes found comparing against an independent manual review (v0.26)

An independently-written manual review of the same repository this session's
scans target (anything-llm) was compared against RepoMap's own output. Three
concrete false-positive causes, all fixed:

- **A dummy SDK-required value read as a real secret.** `apiKey: "anythingllm"`
  (a client library that requires a non-empty string, with real auth done via
  a different header) tripped `hardcoded-secret` at "high". `secrets.py`'s
  name-like heuristic covered multi-word identifiers (`anythingllm_authToken`)
  but not a bare single word. Extended (`_BARE_WORD`): a purely alphabetic,
  4-24 character single word is name-like, not credential-shaped — the same
  accepted trade-off the existing heuristic already documents (a real
  diceware-style passphrase is missed), just widened by one case.
- **`path.basename` (JS) wasn't a recognised sanitizer.** `san.pathnorm` only
  covered Python's `os.path.basename`; Node's own equivalent — an extremely
  common upload-handling containment idiom — was invisible, so a value
  correctly reduced to a bare filename still read as an unsanitised
  path-traversal flow. Also needed to tolerate Prettier-wrapped chained calls
  (`path
  .basename(...)`, a literal `.` doesn't match across a newline).
- **A containment check applied as a separate `if (!guard(...)) throw`, not a
  value transform, is invisible to the sanitizer catalog by construction** —
  that catalog only matches sanitizers inside an assignment's right-hand side.
  `isWithin(path.resolve(base), path.resolve(target))` a few lines after the
  path is built is a real, common defense the taint engine cannot see today.
  Rather than guess at a proper control-flow-guard model in taint.py (a real
  future improvement, not attempted here), `securityscan._demote_flows_with_
  a_nearby_containment_guard` follows the same precedent as the existing
  `Path(x).name` suppression: when a call shaped like `isWithin`/
  `pathContains`/`isSafePath` appears within 30 lines of the sink, the
  finding is **demoted to low** (kept visible in Observations, not hidden —
  the heuristic cannot confirm the guard actually applies to this exact
  value, so it is a lead, not a suppression).

Measured on the reference repo: 3 fabricated "high" hardcoded-secret findings
-> 0; path-traversal/file-write findings at medium+ severity 10 -> 7 (one
further demoted to low). The manual-review benchmark score is unchanged
(23/42) — these are precision fixes, not new true positives.

## `subprocess.*` without `shell=True` demoted (v0.29)

`subprocess.run/call/Popen/check_output/check_call` **without** `shell=True`
never invokes a shell — Python hands the argument list straight to `execve`,
so no shell metacharacter is ever interpreted. That is precisely why the
list form is the documented-safe alternative to `os.system`, and is the
same distinction Bandit draws (B602 `shell=True` vs. the much lower B603
without it). Found as a real false positive: a value reaching
`subprocess.run([...], input=tainted.encode(), ...)` flows to the process's
STDIN, not argv or a shell, and was flagged `command-injection` at high
severity regardless. Demoted (not suppressed — an argv-injection risk can
still exist) to low/0.3 when no `shell=True` appears in the call.
`os.system`/`os.popen`/`commands.getoutput` are excluded — those always use
a shell.

## Known limitations

- Intra-procedural precision only; inter-procedural is shallow and positional
  (keyword/spread args, overloads, higher-order functions lose precision).
- No type inference: `obj.method()` where `obj`'s type is unknown does not chain.
- No alias analysis, no container/field sensitivity beyond identifier text.
- Sanitiser recognition is pattern-based: a custom validator is invisible (→
  possible false positive); an ineffective one that looks like a sanitiser
  suppresses a real flow (→ possible false negative).
- Reflection, dynamic dispatch, `eval`, code generation, macros: out of scope.

Every step of every path points at a real `file:line` from the IR — the engine
reports uncertainty, it does not invent flow.
