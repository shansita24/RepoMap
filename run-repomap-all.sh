#!/usr/bin/env bash
# Run every RepoMap mode (ci, review on your Claude subscription, full-scan) on one repository, on your own computer.
#
#   bash run-repomap-all.sh <repomap-fixes.patch> <repo-to-scan> [base-commit]
#
# - Clones RepoMap to ~/repomap-run/RepoMap (once), applies the patch, installs it in a virtualenv there.
# - Your token: CLAUDE_CODE_OAUTH_TOKEN in your shell, or in ~/repomap-run/RepoMap/.env.local or ~/.repomap/.env (chmod 600).
#   It is never printed. Without it the review still runs, without AI.
# - base-commit: the PR's starting point (default: the repo's merge base with origin/main or origin/master).
# - Reports land in ~/repomap-run/out/<repo name>/{ci,review,full}.
set -euo pipefail

PATCH="$(cd "$(dirname "${1:?usage: run-repomap-all.sh <patch> <repo> [base]}")" && pwd)/$(basename "$1")"
TARGET="$(cd "${2:?usage: run-repomap-all.sh <patch> <repo> [base]}" && pwd)"
WORK="${REPOMAP_RUN_DIR:-$HOME/repomap-run}"
RM="$WORK/RepoMap"
OUT="$WORK/out/$(basename "$TARGET")"

say() { printf '\n== %s\n' "$*"; }

say "RepoMap with the fixes"
mkdir -p "$WORK"
if [ ! -d "$RM/.git" ]; then
  git clone -q https://github.com/shansita24/RepoMap "$RM"
fi
if [ ! -f "$RM/repomap/localenv.py" ]; then
  git -C "$RM" -c user.name="repomap-run" -c user.email="repomap-run@localhost" am -q "$PATCH"
fi
git -C "$RM" log --oneline -1

say "install (virtualenv in $WORK/venv)"
command -v python3 >/dev/null || { echo "python3 (3.10 or newer) is required"; exit 1; }
[ -x "$WORK/venv/bin/repomap" ] || {
  python3 -m venv "$WORK/venv"
  "$WORK/venv/bin/pip" install -q --disable-pip-version-check -c "$RM/constraints.txt" -e "$RM[triage,external]"
}
export PATH="$WORK/venv/bin:$PATH"
repomap --version

say "tools"
for t in semgrep bandit checkov gitleaks claude; do
  if command -v "$t" >/dev/null; then echo "  $t: ok"; else echo "  $t: MISSING"; fi
done
command -v gitleaks >/dev/null || echo "  (secret scanning needs gitleaks: brew install gitleaks)"
command -v claude >/dev/null || echo "  (the AI review needs Claude Code: npm install -g @anthropic-ai/claude-code)"

TOKEN_SOURCE=""
if [ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then TOKEN_SOURCE="your shell"
elif grep -qs '^CLAUDE_CODE_OAUTH_TOKEN=.' "$RM/.env.local"; then TOKEN_SOURCE="$RM/.env.local"
elif grep -qs '^CLAUDE_CODE_OAUTH_TOKEN=.' "$HOME/.repomap/.env"; then TOKEN_SOURCE="$HOME/.repomap/.env"
fi
if [ -n "$TOKEN_SOURCE" ] && command -v claude >/dev/null; then
  echo "  token: found in $TOKEN_SOURCE -> the review uses your Claude subscription (sonnet investigates, opus verifies)"
  export REPOMAP_HYPOTHESIS_PROVIDER=claude-code REPOMAP_HYPOTHESIS_MODEL=sonnet
  export REPOMAP_VERIFICATION_PROVIDER=claude-code REPOMAP_VERIFICATION_MODEL=opus
  export REPOMAP_PREFILTER_PROVIDER=none REPOMAP_CONFIDENCE_PROVIDER=none
  AI=1
else
  echo "  token or claude: not found -> the review runs without AI (scanner leads only)"
  AI=0
fi

BASE="${3:-}"
if [ -z "$BASE" ]; then
  for b in origin/main origin/master; do
    BASE="$(git -C "$TARGET" merge-base "$b" HEAD 2>/dev/null || true)"
    [ -n "$BASE" ] && break
  done
fi
[ -n "$BASE" ] || { echo "give a base commit: run-repomap-all.sh <patch> <repo> <base>"; exit 1; }
echo "  repo: $TARGET"
echo "  base: $BASE ($(git -C "$TARGET" diff --name-only "$BASE" HEAD | wc -l | tr -d ' ') changed files)"
mkdir -p "$OUT"
cd "$TARGET"

run() {
  local name="$1"; shift
  say "$name"
  local start=$SECONDS
  if "$@" > "$OUT/$name.log" 2>&1; then rc=0; else rc=$?; fi
  grep -v '^  \(parse\|cache\) ' "$OUT/$name.log" | tail -n 12
  echo "  -> exit $rc in $((SECONDS - start)) s; full log: $OUT/$name.log"
}

run ci        repomap ci . --base "$BASE" --scope slice --sarif "$OUT/ci.sarif" --external-timeout 600
run review    repomap pr-check . --base "$BASE" --scope slice --token-budget "${REPOMAP_TOKEN_BUDGET:-150000}" --max-seconds 900 -o "$OUT/review"
run full-scan env -u CLAUDE_CODE_OAUTH_TOKEN repomap security . --history --external semgrep,bandit,checkov,gitleaks --external-timeout 600 -o "$OUT/full"

say "done"
echo "  PR comment:      $OUT/review/pr-comment.md"
echo "  full report:     $OUT/full/security.md"
echo "  ci SARIF:        $OUT/ci.sarif"
[ "$AI" = 1 ] && echo "  AI tokens spent: see 'tokens:' in $OUT/review.log"
echo "  RepoMap's cache is in $TARGET/.repomap (safe to delete)"
