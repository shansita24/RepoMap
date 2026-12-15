"""Look first, then choose the tools: detect the repository's languages, frameworks and infrastructure files, and run only the scanners that
can find something there.

A scanner pointed at a repository it cannot read either reports nothing (and the silence looks like safety) or reports rule hits that do not
apply. Running Bandit on a repository with no Python, or Checkov on one with no Dockerfile, Terraform, Kubernetes or CI files, adds time,
noise and duplicate findings and no coverage. The plan below is deterministic, comes from RepoMap's own file index (never from file names
alone) and records the reason for every scanner it skips, so a skipped scanner is a documented decision, not a silent gap.

  * gitleaks   always: a secret does not depend on a language
  * repomap    always: language-neutral hygiene and the native rules for every language it parses
  * semgrep    when there is source in a language its rules cover
  * bandit     only when there are Python files
  * shellcheck only when there are shell scripts and ShellCheck is installed (optional)
  * checkov    only when there are Dockerfiles, Compose, Terraform, Helm, Kubernetes or CI workflow files
  * osv        only when asked for (it calls the network) and only when dependencies were found

An explicit `--scanners` list or `scanners:` in the config is respected exactly; automatic selection never overrides a person's choice.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from ..sast.context import SecurityContext
from .precision import frameworks_in_use

#: languages Semgrep's rules cover that RepoMap's file index names
SEMGREP_LANGUAGES = {"python", "javascript", "typescript", "java", "go", "php", "ruby", "csharp", "kotlin", "scala", "c", "cpp", "rust", "swift",
                     "terraform", "dockerfile", "yaml", "json", "html"}
#: of those, the ones that are source code (a repository of only YAML and Markdown is not a Semgrep target)
SOURCE_LANGUAGES = {"python", "javascript", "typescript", "java", "go", "php", "ruby", "csharp", "kotlin", "scala", "c", "cpp", "rust", "swift"}


@dataclass
class Stack:
    languages: dict = field(default_factory=dict)       # language -> file count (source files RepoMap recognised)
    frameworks: list = field(default_factory=list)
    iac: dict = field(default_factory=dict)             # docker | compose | terraform | helm | kubernetes | ci -> file count
    dependencies: int = 0
    shell: int = 0                                      # shell scripts (by extension or shebang)

    def as_dict(self) -> dict:
        return {"languages": self.languages, "frameworks": self.frameworks, "iac": self.iac, "dependencies": self.dependencies,
                "shell": self.shell}

    def line(self) -> str:
        langs = ", ".join(f"{k} ({v})" for k, v in sorted(self.languages.items(), key=lambda kv: -kv[1])[:6]) or "no source files"
        iac = ", ".join(f"{k} ({v})" for k, v in sorted(self.iac.items())) or "none"
        return f"stack: languages {langs}; frameworks {', '.join(self.frameworks) or 'none recognised'}; infrastructure {iac}"


def detect_stack(ctx: SecurityContext) -> Stack:
    langs = Counter(f.get("language") for f in ctx.model.get("files", []) if f.get("language") in SOURCE_LANGUAGES)
    iac = {k: len(v) for k, v in ctx.deployment_files().items() if k in ("docker", "compose", "terraform", "helm", "kubernetes", "ci")}
    shell = sum(1 for f in ctx.model.get("files", []) if f.get("language") in ("bash", "shell", "sh")
                or str(f.get("path", "")).lower().endswith((".sh", ".bash", ".ksh")))
    return Stack(dict(langs), sorted(frameworks_in_use(ctx)), iac, len(ctx.dependencies), shell)


@dataclass
class ScanPlan:
    run: tuple = ()
    skipped: dict = field(default_factory=dict)         # scanner -> why it was not run
    why: dict = field(default_factory=dict)             # scanner -> why it was run
    mode: str = "auto"

    def as_dict(self) -> dict:
        return {"mode": self.mode, "run": list(self.run), "skipped": self.skipped, "why": self.why}

    def line(self) -> str:
        if self.mode != "auto":
            return f"scanner plan: {self.mode}: " + ", ".join(self.run)
        out = "scanner plan: running " + ", ".join(self.run)
        if self.skipped:
            out += "; skipped " + "; ".join(f"{k} ({v})" for k, v in self.skipped.items())
        return out


def plan_scanners(stack: Stack, requested: tuple[str, ...], *, explicit: bool = False, auto: bool = True) -> ScanPlan:
    if explicit or not auto:
        return ScanPlan(tuple(requested), mode="explicit" if explicit else "all")
    plan = ScanPlan(mode="auto")
    for name in requested:
        reason_skip = ""
        if name == "bandit" and not stack.languages.get("python"):
            reason_skip = "no Python files"
        elif name == "shellcheck" and not stack.shell:
            reason_skip = "no shell scripts"
        elif name == "shellcheck" and not __import__("shutil").which("shellcheck"):
            reason_skip = "shellcheck is not installed (optional)"
        elif name == "checkov" and not stack.iac:
            reason_skip = "no Dockerfile, Compose, Terraform, Helm, Kubernetes or CI workflow files"
        elif name == "semgrep" and not stack.languages and not stack.iac:
            reason_skip = "no source files or infrastructure files its rules cover"
        elif name == "osv" and not stack.dependencies:
            reason_skip = "no dependencies found"
        if reason_skip:
            plan.skipped[name] = reason_skip
        else:
            plan.run += (name,)
            plan.why[name] = {"bandit": f"{stack.languages.get('python', 0)} Python file(s)",
                              "checkov": "infrastructure files: " + ", ".join(sorted(stack.iac)),
                              "semgrep": "source in " + ", ".join(sorted(stack.languages)) if stack.languages else "infrastructure files",
                              "gitleaks": "secrets do not depend on language", "repomap": "language-neutral hygiene and native rules",
                              "shellcheck": f"{stack.shell} shell script(s)",
                              "osv": f"{stack.dependencies} dependencies"}.get(name, "requested")
    return plan
