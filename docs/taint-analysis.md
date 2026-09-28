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
