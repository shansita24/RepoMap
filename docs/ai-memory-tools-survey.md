# Open-source AI-memory & repository-intelligence tools — a survey

Companion to **RepoMap**. RepoMap produces *deterministic code facts* and stores
them in SQLite. This document surveys the open-source tooling for the layers that
would sit **on top** of that store to give an agentic SAST system memory.

> Feature sets in this space move fast. Treat specific numbers as "as of writing,
> verify before relying on it"; architecture and intended use are the stable
> parts. Nothing here is a dependency of RepoMap.

---

## 1. Six related-but-different problems

People say "AI memory" for at least six distinct things. RepoMap owns the first
two; the rest are downstream.

| # | Concern | Question it answers | Typical tech | RepoMap's role |
|---|---|---|---|---|
| 1 | **Repository parsing** | "What symbols / calls / endpoints exist?" | AST, tree-sitter | **this is RepoMap** |
| 2 | **Repository knowledge storage** | "Persist those facts, incrementally, queryably." | SQLite / Postgres, content hashing | **RepoMap's SQLite store** |
| 3 | **Semantic memory** | "Find the code/fact *related in meaning* to this question." | embeddings + ANN index | consumes RepoMap's rows |
| 4 | **Vector search** | "Given a query vector, return nearest stored vectors." | FAISS, sqlite-vec, LanceDB, Qdrant | index built from #2 |
| 5 | **Graph memory** | "Traverse typed relationships / temporal facts." | property/knowledge graphs | RepoMap's call+import graph is a seed |
| 6 | **Agent memory** | "What did the agent learn/do across sessions & users?" | Mem0, Letta, Zep, LangMem | orchestrates #3–#5 |

Key point for the SAST use case: **#1–#2 must be deterministic and complete**
(you cannot miss a sink because an embedding was fuzzy). #3–#6 are best-effort
recall aids layered over that ground truth — never a replacement for it.

---

## 2. Tool-by-tool

Each tool below is assessed on: *what it does · architecture · storage model ·
vector support · graph support · persistence · strengths · weaknesses · how it
could integrate with RepoMap.*

### 2.1 Mem0 (`mem0ai/mem0`) — agent memory framework

- **What it does.** A memory API for LLM apps: you pass messages, an LLM extracts
  salient facts, it dedupes/updates them against what's stored, and returns
  relevant memories on retrieval. Scoped by `user_id` / `agent_id` / `run_id`.
- **Architecture.** Orchestration layer (`add` / `search` / `update` / `get_all`)
  over a pluggable vector store + optional graph store + an LLM for
  extraction/consolidation.
- **Storage model.** Vector store of choice (Qdrant, Chroma, pgvector, …) for the
  memory embeddings; optional graph DB for entity relationships; a small
  metadata DB for scoping.
- **Vector support.** Yes — core mechanism (delegated to the backing store).
- **Graph support.** Optional "graph memory" mode (Neo4j / Memgraph) for
  entity-relationship recall.
- **Persistence.** Whatever the backends persist; self-host or managed cloud.
- **Strengths.** Least-effort path to per-user long-term memory; handles the
  extract/merge/decay loop; Apache-2.0.
- **Weaknesses.** Every `add`/`search` can cost LLM calls (latency + $); recall
  quality depends on extraction prompts; not built for "index this whole
  codebase" bulk facts.
- **RepoMap integration.** Feed RepoMap's `report.json` symbols/endpoints as
  pre-structured "facts about this repo" (skip Mem0's extraction step); let an
  agent add its own review findings as separate scoped memories.

### 2.2 Letta / MemGPT (`letta-ai/letta`) — self-editing agent memory OS

- **What it does.** Runs agents whose memory is *self-managed*: a small always-in-
  context **core memory** (persona + key facts) plus **archival** / **recall**
  memory the agent pages in and out via tool calls (the MemGPT pattern).
- **Architecture.** A server owning the agent loop; memory tiers backed by a DB;
  function-calling to move data between tiers.
- **Storage model.** Postgres or SQLite for agent state + archival memory;
  pgvector for archival semantic search.
- **Vector support.** Yes, for archival memory.
- **Graph support.** No first-class knowledge graph.
- **Persistence.** Full agent state persisted between sessions; agents are
  long-lived objects.
- **Strengths.** Best fit for autonomous, long-running agents that should curate
  memory over weeks; principled tiering; Apache-2.0.
- **Weaknesses.** Opinionated — it wants to own the agent runtime; heavier to
  embed as "just a memory store"; core-memory context budget is small.
- **RepoMap integration.** Load repo facts into archival memory once; the SAST
  agent keeps triage state / rule hypotheses in core memory across a long audit.

### 2.3 Zep (`getzep/zep`) — long-term memory service

- **What it does.** A memory *service* for chat/agent apps: ingests message
  history, builds a **temporal knowledge graph**, serves hybrid
  (semantic + graph + recency) retrieval, and invalidates superseded facts.
- **Architecture.** Service in front of a graph engine (**Graphiti**, below) +
  vector search; SDKs for the app side.
- **Storage model.** Graph DB (Neo4j / FalkorDB) for the knowledge graph +
  embeddings for semantic search; metadata store for sessions/users.
- **Vector support.** Yes (hybrid retrieval).
- **Graph support.** Yes — central; bi-temporal.
- **Persistence.** Durable graph + vectors; OSS core, also a managed cloud.
- **Strengths.** "Stays correct over months"; fact supersession; good when
  relationships and *when a fact was true* matter.
- **Weaknesses.** Operational weight (a graph DB to run); overkill for a static
  codebase snapshot; tuned for conversational history more than code.
- **RepoMap integration.** Not the natural fit for code facts; useful if the SAST
  agent accumulates *findings over time across many audits* and needs "this file
  was flagged for X in the last run, now changed".

### 2.4 Graphiti (`getzep/graphiti`) — temporal knowledge-graph engine

- **What it does.** Builds and incrementally updates a temporally-aware knowledge
  graph from text/events; bi-temporal edges (valid-time + ingestion-time);
  hybrid graph + semantic search. Usable standalone (it's the engine under Zep).
- **Architecture.** Python library writing to a graph DB; LLM used for entity/
  relation extraction on ingest.
- **Storage model.** Neo4j / FalkorDB / Kùzu.
- **Vector support.** Yes — node/edge embeddings for hybrid queries.
- **Graph support.** It *is* the graph.
- **Persistence.** In the graph DB; incremental (no full re-index per update).
- **Strengths.** "What was true when" queries; relationship traversal; incremental.
- **Weaknesses.** Needs a graph DB; LLM cost on ingest; modelling code as a
  temporal KG is non-trivial.
- **RepoMap integration.** RepoMap already emits a code graph (imports, resolved
  calls, endpoint→handler). Loading those as typed edges into Graphiti — with
  RepoMap's `analysis_runs` timestamps as valid-time — gives a queryable,
  time-versioned architecture graph without RepoMap needing an LLM.

### 2.5 sqlite-vec (`asg017/sqlite-vec`) — vectors inside SQLite

- **What it does.** A SQLite extension adding vector columns + KNN search
  (`vec0` virtual tables). Successor to `sqlite-vss`. Pure C, no server.
- **Architecture.** Loadable extension; queries are plain SQL
  (`SELECT … ORDER BY distance LIMIT k`).
- **Storage model.** Vectors live in the *same SQLite file* as your other tables.
- **Vector support.** Brute-force and (increasingly) ANN; float/​int8/binary.
- **Graph support.** None — it's a vector index; you JOIN to your own tables.
- **Persistence.** It's a SQLite file. Trivial to ship, back up, diff.
- **Strengths.** Zero new infrastructure; transactional with your data; perfect
  for embedded / CLI tools; MIT/Apache.
- **Weaknesses.** Not for billions of vectors or high-QPS multi-tenant serving;
  ANN features newer than the incumbents'.
- **RepoMap integration — the recommended path.** Add a `vec0` table to
  `repomap.db` keyed by `symbol.id` / `endpoint.id`. Embed each symbol's
  signature+doc and each endpoint's method+path+handler. A future
  `repomap ask "where is auth handled?"` does `embed(query)` → KNN → JOIN back to
  `symbols`. Re-embed only when the owning file's `sha256` changed — reuse the
  existing cache key. No server, no new dependency class, same backup story.

### 2.6 LanceDB (`lancedb/lancedb`) — embedded vector database

- **What it does.** An embedded, file-based vector DB on the Lance columnar
  format; vector + scalar filtering, versioned tables, no server.
- **Architecture.** In-process library (Python/JS/Rust); data on local disk or
  object storage.
- **Storage model.** Lance files (columnar, zero-copy, versioned) — separate from
  your app DB.
- **Vector support.** Yes — IVF/HNSW ANN, hybrid + full-text.
- **Graph support.** None.
- **Persistence.** Durable Lance dataset; built-in table versioning / time-travel.
- **Strengths.** Scales past sqlite-vec while staying serverless; good analytics
  story; handles millions of vectors comfortably.
- **Weaknesses.** A second store to manage alongside `repomap.db`; its versioning
  overlaps RepoMap's own run history.
- **RepoMap integration.** The upgrade from sqlite-vec once a knowledge base
  spans many large repos and one SQLite file is a bottleneck. Key rows by the
  same stable ids so the two stores stay join-able.

### 2.7 Chroma (`chroma-core/chroma`) — batteries-included vector store

- **What it does.** Developer-friendly vector store: collections, add/query,
  optional built-in embedding functions; runs in-process or as a server.
- **Architecture.** Python/JS client; SQLite + a vector index (HNSW) locally, or
  client/server (now with a Rust core).
- **Storage model.** Per-collection; metadata + documents + embeddings together.
- **Vector support.** Yes — HNSW; metadata filtering.
- **Graph support.** None.
- **Persistence.** Local persistent dir or the server's backend.
- **Strengths.** Fastest "hello world" for RAG; good docs; Apache-2.0.
- **Weaknesses.** Historically rocky on very large collections / concurrency;
  another moving part; overlaps what sqlite-vec already gives RepoMap for free.
- **RepoMap integration.** Fine for a quick prototype of semantic code search;
  for production prefer sqlite-vec (no extra store) or Qdrant (scale).

### 2.8 Qdrant (`qdrant/qdrant`) — production vector database (server)

- **What it does.** A dedicated vector search engine: HNSW ANN, rich payload
  filtering, quantization, sharding/replication, hybrid & multi-vector.
- **Architecture.** Standalone Rust service; REST/gRPC; client libs.
- **Storage model.** Collections of points `{id, vector(s), payload}`; own
  on-disk format + WAL.
- **Vector support.** Best-in-class of this list; scalar/product quantization,
  named vectors, sparse vectors.
- **Graph support.** None (payload filters only).
- **Persistence.** Durable; snapshots; clustering.
- **Strengths.** The scale/QPS/filtering answer; mature; Apache-2.0.
- **Weaknesses.** A server to run and operate; overkill until the knowledge base
  is large and multi-tenant.
- **RepoMap integration.** The destination when RepoMap becomes a service
  indexing an org's entire code estate; a worker reads `repomap.db` rows and
  upserts points keyed by RepoMap's ids, payload = `{language, kind, file, repo}`
  for filtered semantic search.

### 2.9 FAISS (`facebookresearch/faiss`) — vector index library

- **What it does.** The foundational ANN library (flat, IVF, HNSW, PQ/OPQ, GPU).
  A library, not a database — no persistence layer, metadata, or server of its
  own.
- **Architecture.** C++ core with Python bindings; you own the index lifecycle.
- **Storage model.** None — you `write_index` / `read_index` to a file and keep
  the id↔metadata mapping yourself.
- **Vector support.** The reference implementation many others build on.
- **Graph support.** None.
- **Persistence.** Manual (serialize the index; store the mapping elsewhere).
- **Strengths.** Fastest/most flexible pure ANN; GPU; battle-tested; MIT.
- **Weaknesses.** You build everything around it (ids, filters, updates,
  durability); awkward for incremental upserts.
- **RepoMap integration.** Only if you need a very specific index type or GPU
  search and are willing to own the plumbing. For RepoMap's "one file, keep it
  simple" ethos, sqlite-vec is the better default; FAISS is what sqlite-vec /
  LanceDB / Qdrant use under the hood anyway.

---

## 3. Decision table

| You want… | Reach for |
|---|---|
| Embedded semantic search over RepoMap's own facts, no new infra | **sqlite-vec** (in `repomap.db`) |
| Same, but past what one SQLite file handles | **LanceDB** |
| Org-scale, multi-repo, filtered semantic search as a service | **Qdrant** |
| A quick RAG prototype | **Chroma** |
| Time-versioned architecture graph ("what changed since last audit") | **Graphiti** (fed by RepoMap's graph + run timestamps) |
| Per-user / per-session agent memory with auto extraction | **Mem0** |
| A long-running autonomous SAST agent that curates its own memory | **Letta** |
| Managed long-term memory with fact supersession | **Zep** |
| Raw ANN building block / GPU | **FAISS** |

---

## 3.5 What RepoMap actually implemented

The **sqlite-vec** path in §2.5 is now built — see
[`memory.md`](memory.md) and `repomap/memory.py`:

- a `vec0` table **inside `repomap.db`**, keyed by IR entity id;
- symbols + endpoints + findings embedded with a local **`fastembed`** ONNX
  model by default (no API), plus a dependency-free `hash` embedder for offline
  use;
- **hash-gated** re-embed (per-item `sha1(text)`), so an unchanged repo costs
  zero inference — the same "reuse previous work" idea as the parse cache;
- retrieval order **structured → exact → semantic**; the LLM stays optional.

Everything else in this survey (Mem0, Letta, Zep/Graphiti, LanceDB, Qdrant, …)
remains an *external consumer* option, not a dependency. The decision table
below still applies for scaling past one SQLite file.

## 4. How RepoMap stays ready without adopting any of them

- The SQLite store already has **stable ids**, **source spans**, **language**,
  and **analyzer/version provenance** on every symbol / import / call / endpoint
  / security-location.
- `analysis_runs` timestamps every run → valid-time for a temporal graph.
- The content-hash cache key is the natural **re-embed trigger**: a vector row is
  stale exactly when its file's `sha256` changed.
- Therefore a semantic layer is an *additive* table (sqlite-vec `vec0`) or an
  *external* consumer (LanceDB/Qdrant/Graphiti worker) — the parser architecture
  does not change. Deterministic facts stay the ground truth; embeddings are a
  recall aid on top.

## 5. Evaluating a memory layer (if you add one)

- **LongMemEval** — long-conversation memory: extraction, multi-session &
  temporal reasoning, knowledge updates, abstention.
- **LoCoMo** — very long multi-session dialogues, QA + event summarization.
- For a code/SAST use case, a fixed harness beats a leaderboard: "RepoMap indexed
  repo X; ask 30 architecture questions; measure retrieval precision/recall
  against a hand-labelled key, plus added latency and $ per query."
