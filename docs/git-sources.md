# Git remote URLs as a repo source

Every command that takes a `path` argument (`analyze`, `security`,
`investigate`, `ci`, `serve`, ...) accepts a git remote URL there instead of
a local directory — same argument, no extra flag:

```
repomap security https://github.com/org/repo.git
repomap investigate git@github.com:org/repo.git "find IDOR vulnerabilities"
```

## How detection works

`repomap/gitsource.py::looks_like_git_url` recognises a URI-scheme prefix
(`https://`, `http://`, `git://`, `ssh://`, `file://`, ...) or SCP-style
`user@host:path`. A bare `owner/repo` shorthand is **deliberately not**
recognised — it's genuinely ambiguous with a real local directory of that
name, and guessing wrong there would be worse than requiring the full URL.
A Windows path (`C:\...`) never matches, since it has no `://`.

## Where clones live, and how they're kept current

A recognised URL is cloned once into a persistent cache under
`~/.repomap/repos/<repo-name>-<hash>/`, reused on every subsequent run
against the same URL. Each run:

- First time: `git clone <url> <dest>` — a full clone, not shallow. A
  shallow clone would break `--since <ref>` and `ci --base <ref>`, which
  need real commit history to diff against a ref that may not be the one
  commit a shallow clone would have fetched.
- Every time after: `git fetch --prune origin` then
  `git reset --hard origin/HEAD` — correct even if the upstream branch was
  force-pushed, and safe because this checkout is RepoMap's own, never one
  you edit by hand. RepoMap's own `.repomap/` cache directory living inside
  the clone is untracked, so `reset --hard` never touches it.

Every clone or update prints a visible line before it happens
(`repomap: cloning ...` / `repomap: updating cached clone of ...`) — this
is never silent.

**Different URL forms of the same repo are cached separately.**
`https://github.com/org/repo.git` and `git@github.com:org/repo.git` hash to
different cache entries — no canonicalization is attempted.

## Credentials and private repos

RepoMap never handles credentials itself — no prompts, no token storage,
no new auth surface. A `git clone`/`git fetch` here behaves exactly as it
would if you ran it yourself in the same shell: your existing SSH agent,
git credential helper, or cached HTTPS credentials are what make a private
repo work (or not). If a plain `git clone <url>` wouldn't work unattended
in your environment, neither will this.

## What this does not change

- No shallow-clone / `--depth` option — full clone is the only choice that
  keeps `--since`/`ci --base` correct without extra configuration.
- `repomap investigation <id> --repo <path-or-url>` (replaying a stored
  investigation) accepts the same URL forms, for consistency, but most
  replay use is against a `--cache-dir` you already have — the URL form
  matters there only if you're replaying on a machine that never had the
  original checkout.
- See `docs/limitations.md` for how this fits into RepoMap's overall
  statement of what network access it performs and when.
