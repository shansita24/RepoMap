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
