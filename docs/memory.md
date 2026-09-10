# Semantic memory layer (`repomap/memory.py`)

The deterministic tables answer **exact** questions ("callers of `X`",
"endpoints without authz"). This layer adds **approximate recall**: embed every
symbol, endpoint and finding once, and retrieve by meaning. It is the
RepoMap-native realisation of the recommendation in
[`ai-memory-tools-survey.md`](ai-memory-tools-survey.md) §2.5 — a local, no-API
vector index living **inside the same `repomap.db`**.

## Principles (consistent with the rest of RepoMap)

- **Optional.** Needs `sqlite-vec` + an embedder. If either is missing,
  `memory.available()` is `False` and every entry point is a no-op. The parse /
  security / agent layers never depend on it.
- **Local, no API.** `fastembed` runs a small ONNX model (`BAAI/bge-small-en-v1.5`,
  384-dim) on CPU; the model is cached under the HF cache on first use. A
  dependency-free `hash` embedder (256-dim, hashed bag-of-tokens) is available
  for offline / CI use — lower quality, zero setup.
- **Hash-gated.** Each item carries `content_hash = sha1(text)`. Re-indexing an
  unchanged repo re-embeds **nothing** — one hash per item, zero inference. This
  is the same "reuse of previous work" principle as the parse cache, one level up.
- **Isolated.** This module owns its tables (`memory_items`, `memory_vec`,
  `memory_meta`) and opens its **own** connection (`sqlite-vec` must be loaded on
  the connection). `repomap.store.Store` stays extension-free and untouched.
- **Self-resetting on embedder change.** `memory_meta.embedder` records
  `name/dim`. Open it with a different embedder or dimension and the vector table
  is dropped and rebuilt — vectors from different models are not comparable.

## Data model

```
memory_meta(key, value)                     -- 'embedder' -> 'fastembed:BAAI/bge-small-en-v1.5/384'
memory_items(rowid PK, repo_key, kind, ref_id, text, content_hash, file, line, meta)
memory_vec USING vec0(embedding float[DIM])  -- rowid == memory_items.rowid
```

`kind` ∈ `symbol | endpoint | finding`. `ref_id` is the IR entity id, so a hit
joins straight back to `symbols` / `endpoints` / `findings`.

## What gets embedded

| kind | text |
|---|---|
| `symbol` | `<kind> <qualified_name> <signature> [returns <type>] [<doc>] [<language>]` (skips `__nest__`) |
| `endpoint` | `HTTP endpoint <METHOD> <path> handler <handler> framework <fw>` |
| `finding` | `<severity> security finding <rule_id> <title>: <message> <cwe>` (only after `security`) |

## Usage

```bash
repomap analyze  ./repo --memory                 # build / update (fastembed)
repomap analyze  ./repo --memory --embed hash    # offline, no model download
repomap recall   ./repo "where is the user id looked up"
repomap recall   ./repo "login" --kind endpoint --k 5 --json
repomap status   ./repo                          # shows: memory: N items (...) [embedder]
```

`repomap ask` automatically appends a semantic top-up to its evidence **iff**
`Memory.index_exists()` (a cheap plain-SQLite check — no model load) says an
index was built for that repo. Retrieval order stays **structured → exact →
semantic**; the LLM (`--llm`) remains optional and only rephrases assembled
facts.

## Re-index cost

| Situation | Work |
|---|---|
| First `--memory` run | embed every item once |
| Re-run, nothing changed | one `sha1` per item, 0 embeds |
| Re-run, `k` files changed | embed only items whose `text` changed; prune deleted ids |
| Different `--embed` | drop `memory_vec`, re-embed all |

## Limitations

- `hash` embedder cosine scores can fall outside `[0, 1]` (it is not a trained
  metric space) — it is a functional offline fallback, not a quality baseline.
- KNN is over-fetched then filtered by `repo_key` in Python; in a `repomap.db`
  holding *many* repos a very large `k` may be needed for a small repo. Single-repo
  is the common case.
- Not a replacement for the deterministic tables: a fuzzy match must never be the
  reason a sink is or isn't reported.
