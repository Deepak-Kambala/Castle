#!/usr/bin/env python3
"""castle - PR Trust-Boundary Regression Guard for Chainguard Checks.

Zero-dependency (Python stdlib only), zero-egress static diff guard enforcing:
  CG-001: Chainguard Checks policy regression (.chainguard/ci.yaml, .chainguard/ci/*.yaml)
  CG-002: CI/CD privilege escalation delta (GitHub Actions, Dockerfiles, shell scripts)
  CG-003: Invisible Unicode / Trojan-Source & prompt-injection smuggling
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import sys


LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
        "go.sum",
        "Cargo.lock",
    }
)

BIDI_CHARS = frozenset(
    list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
    + [0x200E, 0x200F, 0x061C]
)

ZERO_WIDTH_CHARS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})

PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:env\s+)?"
    r"(?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh|python3?)\b",
    re.IGNORECASE,
)

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
WORKFLOW_PATH_RE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
CI_YAML_PATH_RE = re.compile(r"^\.chainguard/(?:ci\.ya?ml|ci/[^/]+\.ya?ml)$")
DOCKERFILE_NAME_RE = re.compile(r"^(?:dockerfile(?:\..+)?|.+\.dockerfile)$", re.IGNORECASE)
WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*['\"]?write-all['\"]?\s*(?:#.*)?$")
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)\b", re.IGNORECASE
)
CHECKOUT_USES_RE = re.compile(r"actions/checkout(?:@|\s|$)", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    path: str
    line: int
    column: int
    message: str
    fix: str
    snippet: str = ""

    def format_text(self) -> str:
        loc = f"{self.path}:{self.line}"
        if self.column > 0:
            loc = f"{loc} (col {self.column})"
        lines = [f"[ERROR] {self.rule_id} ({self.category}) {loc}"]
        lines.append(f"  {self.message}")
        if self.snippet:
            lines.append(f"  Snippet: {self.snippet}")
        lines.append(f"  Fix:     {self.fix}")
        return "\n".join(lines)


@dataclass
class CheckPolicy:
    name: str
    line: int
    advisory: bool = False
    advisory_line: int | None = None
    egress: dict[str, int] = field(default_factory=dict)
    policy: str | None = None
    policy_line: int | None = None


@dataclass
class CiConfig:
    global_egress: dict[str, int] = field(default_factory=dict)
    global_policy: str | None = None
    global_policy_line: int | None = None
    checks: dict[str, CheckPolicy] = field(default_factory=dict)


def run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )


def verify_commit(repo: Path, rev: str) -> str | None:
    if not rev:
        return None
    proc = run_git(repo, ["rev-parse", "--verify", f"{rev}^{{commit}}"])
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace").strip()


def resolve_base_revision(repo: Path, explicit_base: str | None) -> str | None:
    """Resolve comparison base commit using Chainguard Checks conventions.

    Priority:
      1. --base CLI argument
      2. CHAINGUARD_BASE_REVISION environment variable (official Checks env var)
      3. HEAD~1 fallback for local multi-commit repos
    """
    candidates: list[str] = []
    if explicit_base:
        candidates.append(explicit_base)
    else:
        env_base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
        if env_base:
            candidates.append(env_base)
        candidates.append("HEAD~1")

    for candidate in candidates:
        resolved = verify_commit(repo, candidate)
        if resolved:
            return resolved
    return None


def get_changed_files(repo: Path, base: str) -> list[tuple[str, str]]:
    """Return list of (status, path) entries between base and HEAD."""
    proc = run_git(
        repo,
        ["-c", "core.quotepath=false", "diff", "--name-status", "-M", "--no-color", base, "HEAD"],
    )
    if proc.returncode != 0:
        return []
    text = proc.stdout.decode("utf-8", errors="replace")
    entries: list[tuple[str, str]] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parts = raw.split("\t")
        status = parts[0]
        if status.startswith("R") and len(parts) >= 3:
            old_path, new_path = parts[1], parts[2]
            if is_ci_yaml(old_path) and not is_ci_yaml(new_path):
                # Renaming a Chainguard Checks config away disables it.
                entries.append(("D", old_path))
            entries.append((status, new_path))
        elif len(parts) >= 2:
            entries.append((status, parts[1]))
    return entries


def parse_unified_diff(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Parse `git diff -U0` output into added lines keyed by new file path."""
    added: dict[str, list[tuple[int, str]]] = {}
    current_path: str | None = None
    next_line = 0
    in_binary = False

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            current_path = None
            in_binary = False
            continue
        if raw.startswith("Binary files "):
            in_binary = True
            current_path = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current_path = None
            elif target.startswith("b/"):
                current_path = target[2:]
            else:
                current_path = target
            if current_path and current_path not in added:
                added[current_path] = []
            continue
        if in_binary or current_path is None:
            continue
        hunk = HUNK_HEADER_RE.match(raw)
        if hunk:
            next_line = int(hunk.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added.setdefault(current_path, []).append((next_line, raw[1:]))
            next_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        elif raw.startswith(" "):
            next_line += 1

    return added


def get_added_lines(repo: Path, base: str) -> dict[str, list[tuple[int, str]]]:
    proc = run_git(
        repo,
        [
            "-c",
            "core.quotepath=false",
            "diff",
            "-U0",
            "-M",
            "--no-color",
            "--diff-filter=ACMR",
            base,
            "HEAD",
        ],
    )
    if proc.returncode != 0:
        return {}
    raw_bytes = proc.stdout
    return parse_unified_diff(raw_bytes.decode("utf-8", errors="replace"))


def read_git_blob(repo: Path, rev: str, path: str) -> str | None:
    proc = run_git(repo, ["show", f"{rev}:{path}"])
    if proc.returncode != 0:
        return None
    if b"\x00" in proc.stdout:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def read_head_file(repo: Path, path: str) -> str | None:
    full = repo / path
    if not full.is_file():
        return None
    data = full.read_bytes()
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def is_lockfile(path: str) -> bool:
    return Path(path).name in LOCKFILE_NAMES


def is_ci_yaml(path: str) -> bool:
    return bool(CI_YAML_PATH_RE.match(path.replace("\\", "/")))


def is_workflow_yaml(path: str) -> bool:
    return bool(WORKFLOW_PATH_RE.search(path.replace("\\", "/")))


def is_shell_or_dockerfile(path: str) -> bool:
    norm = path.replace("\\", "/")
    name = Path(norm).name
    if DOCKERFILE_NAME_RE.match(name):
        return True
    return name.lower().endswith((".sh", ".bash"))


def strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing YAML comment (# ...)."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def unquote_yaml_scalar(value: str) -> str:
    val = value.strip()
    if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
        return val[1:-1]
    return val


def parse_inline_yaml_list(value: str) -> list[str]:
    val = value.strip()
    if not (val.startswith("[") and val.endswith("]")):
        return []
    inner = val[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    for ch in inner:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "," and not in_single and not in_double:
            item = unquote_yaml_scalar("".join(current))
            if item:
                items.append(item)
            current = []
            continue
        current.append(ch)
    tail = unquote_yaml_scalar("".join(current))
    if tail:
        items.append(tail)
    return items


def parse_inline_network_map(value: str) -> tuple[str | None, list[str]]:
    """Parse flow-style YAML network mappings like `{policy: deny, egress: ["*"]}`."""
    val = value.strip()
    if not (val.startswith("{") and val.endswith("}")):
        return (None, [])
    inner = val[1:-1].strip()
    if not inner:
        return (None, [])

    parts: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    bracket_depth = 0
    for ch in inner:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "," and bracket_depth == 0:
                parts.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    if current:
        parts.append("".join(current).strip())

    policy: str | None = None
    egress: list[str] = []
    for part in parts:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        key = unquote_yaml_scalar(k).lower()
        val_str = v.strip()
        if key == "policy" and val_str:
            policy = unquote_yaml_scalar(val_str).lower()
        elif key == "egress":
            if val_str.startswith("["):
                egress.extend(parse_inline_yaml_list(val_str))
            elif val_str:
                egress.append(unquote_yaml_scalar(val_str))
    return (policy, egress)


def parse_ci_yaml(text: str) -> CiConfig:
    """Parse security-relevant keys from .chainguard/ci.yaml without PyYAML."""
    cfg = CiConfig()
    lines = text.splitlines()

    top_section: str | None = None
    in_checks = False
    checks_indent = 0
    current_check: CheckPolicy | None = None
    check_indent = 0
    in_check_network = False
    check_network_indent = 0
    in_check_egress = False
    check_egress_indent = 0
    in_global_network = False
    global_network_indent = 0
    in_global_egress = False
    global_egress_indent = 0

    for lineno, raw in enumerate(lines, start=1):
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        # Reset nested contexts when dedenting
        if in_check_egress and indent <= check_egress_indent and not stripped.startswith("-"):
            in_check_egress = False
        if in_check_network and indent <= check_network_indent:
            in_check_network = False
            in_check_egress = False
        if in_global_egress and indent <= global_egress_indent and not stripped.startswith("-"):
            in_global_egress = False
        if in_global_network and indent <= global_network_indent:
            in_global_network = False
            in_global_egress = False

        if indent == 0 and ":" in stripped:
            key, rest = stripped.split(":", 1)
            key = unquote_yaml_scalar(key)
            val = rest.strip()
            top_section = key
            in_checks = key == "checks"
            checks_indent = indent
            current_check = None
            in_global_network = key == "network"
            global_network_indent = indent
            in_global_egress = False
            in_check_network = False
            in_check_egress = False
            if key == "network" and val.startswith("{"):
                pol, items = parse_inline_network_map(val)
                if pol is not None:
                    cfg.global_policy = pol
                    cfg.global_policy_line = lineno
                for item in items:
                    cfg.global_egress.setdefault(item.lower(), lineno)
                in_global_network = False
            continue

        # Global network block
        if top_section == "network" and in_global_network:
            if in_global_egress and stripped.startswith("-"):
                item = unquote_yaml_scalar(stripped[1:])
                if item:
                    cfg.global_egress.setdefault(item.lower(), lineno)
                continue
            if ":" in stripped and indent > global_network_indent:
                key, rest = stripped.split(":", 1)
                key = unquote_yaml_scalar(key)
                val = rest.strip()
                if key == "policy" and val:
                    cfg.global_policy = unquote_yaml_scalar(val).lower()
                    cfg.global_policy_line = lineno
                elif key == "egress":
                    if val.startswith("["):
                        for item in parse_inline_yaml_list(val):
                            cfg.global_egress.setdefault(item.lower(), lineno)
                    else:
                        in_global_egress = True
                        global_egress_indent = indent
            continue

        # Checks block
        if in_checks and indent > checks_indent:
            # Handle check egress list items
            if current_check is not None and in_check_egress and stripped.startswith("-"):
                item = unquote_yaml_scalar(stripped[1:])
                if item:
                    current_check.egress.setdefault(item.lower(), lineno)
                continue

            # New check entry directly under checks:
            if current_check is None or indent <= check_indent:
                if ":" in stripped and not stripped.startswith("-"):
                    name, _rest = stripped.split(":", 1)
                    name = unquote_yaml_scalar(name)
                    current_check = CheckPolicy(name=name, line=lineno)
                    cfg.checks[name] = current_check
                    check_indent = indent
                    in_check_network = False
                    in_check_egress = False
                continue

            # Inside a check's network block
            if in_check_network and indent > check_network_indent and ":" in stripped:
                key, rest = stripped.split(":", 1)
                key = unquote_yaml_scalar(key)
                val = rest.strip()
                if key == "policy" and val:
                    current_check.policy = unquote_yaml_scalar(val).lower()
                    current_check.policy_line = lineno
                elif key == "egress":
                    if val.startswith("["):
                        for item in parse_inline_yaml_list(val):
                            current_check.egress.setdefault(item.lower(), lineno)
                    else:
                        in_check_egress = True
                        check_egress_indent = indent
                continue

            # Direct keys inside a check
            if indent > check_indent and ":" in stripped and not stripped.startswith("-"):
                key, rest = stripped.split(":", 1)
                key = unquote_yaml_scalar(key)
                val = rest.strip()
                if key == "advisory":
                    current_check.advisory = unquote_yaml_scalar(val).lower() == "true"
                    current_check.advisory_line = lineno
                elif key == "network":
                    if val.startswith("{"):
                        pol, items = parse_inline_network_map(val)
                        if pol is not None:
                            current_check.policy = pol
                            current_check.policy_line = lineno
                        for item in items:
                            current_check.egress.setdefault(item.lower(), lineno)
                        in_check_network = False
                        in_check_egress = False
                    else:
                        in_check_network = True
                        check_network_indent = indent
                        in_check_egress = False

    return cfg


def check_chainguard_policy(
    repo: Path,
    base: str,
    changed_files: list[tuple[str, str]],
) -> list[Finding]:
    """CG-001: Detect security regressions in .chainguard/ci.yaml & .chainguard/ci/*.yaml."""
    findings: list[Finding] = []

    for status, path in changed_files:
        if not is_ci_yaml(path):
            continue

        base_text = read_git_blob(repo, base, path)
        if base_text is None:
            # Newly added CI config file; nothing regressed from base.
            continue

        if status.startswith("D"):
            findings.append(
                Finding(
                    rule_id="CG-001d",
                    category="check-removed",
                    path=path,
                    line=1,
                    column=0,
                    message=f"Chainguard Checks config '{path}' was deleted.",
                    fix="Restore the config file or document explicit maintainer sign-off.",
                )
            )
            continue

        head_text = read_head_file(repo, path)
        if head_text is None:
            continue

        base_cfg = parse_ci_yaml(base_text)
        head_cfg = parse_ci_yaml(head_text)

        # Global egress widened
        for host, lineno in sorted(head_cfg.global_egress.items(), key=lambda x: x[1]):
            if host not in base_cfg.global_egress:
                note = " (wildcard allows any domain!)" if host == "*" else ""
                findings.append(
                    Finding(
                        rule_id="CG-001a",
                        category="egress-widened",
                        path=path,
                        line=lineno,
                        column=0,
                        message=f"Global network.egress added new host '{host}'{note}.",
                        fix="Remove unnecessary egress hosts and allowlist only exact required domains.",
                        snippet=f"- {host}",
                    )
                )

        # Global network policy weakened
        if base_cfg.global_policy == "destroy" and head_cfg.global_policy != "destroy":
            findings.append(
                Finding(
                    rule_id="CG-001b",
                    category="egress-policy-weakened",
                    path=path,
                    line=head_cfg.global_policy_line or 1,
                    column=0,
                    message=(
                        f"Global network.policy weakened from 'destroy' to "
                        f"'{head_cfg.global_policy or 'deny (default)'}'."
                    ),
                    fix="Restore 'policy: destroy' so unauthorized egress terminates the microVM.",
                )
            )

        # Removed checks
        for name, base_chk in base_cfg.checks.items():
            if name not in head_cfg.checks:
                findings.append(
                    Finding(
                        rule_id="CG-001d",
                        category="check-removed",
                        path=path,
                        line=base_chk.line,
                        column=0,
                        message=f"Existing check '{name}' was removed from '{path}'.",
                        fix=f"Restore check '{name}' instead of deleting it to pass CI.",
                    )
                )
                continue

            head_chk = head_cfg.checks[name]

            # Blocking -> advisory: true
            if not base_chk.advisory and head_chk.advisory:
                findings.append(
                    Finding(
                        rule_id="CG-001c",
                        category="check-made-advisory",
                        path=path,
                        line=head_chk.advisory_line or head_chk.line,
                        column=0,
                        message=f"Check '{name}' changed from blocking to 'advisory: true'.",
                        fix="Restore blocking enforcement or document explicit security sign-off.",
                        snippet="advisory: true",
                    )
                )

            # Per-check egress widened
            for host, lineno in sorted(head_chk.egress.items(), key=lambda x: x[1]):
                if host not in base_chk.egress:
                    note = " (wildcard allows any domain!)" if host == "*" else ""
                    findings.append(
                        Finding(
                            rule_id="CG-001a",
                            category="egress-widened",
                            path=path,
                            line=lineno,
                            column=0,
                            message=f"Check '{name}' added new network.egress host '{host}'{note}.",
                            fix="Remove unnecessary egress hosts and allowlist only exact required domains.",
                            snippet=f"- {host}",
                        )
                    )

            # Per-check policy weakened
            if base_chk.policy == "destroy" and head_chk.policy != "destroy":
                findings.append(
                    Finding(
                        rule_id="CG-001b",
                        category="egress-policy-weakened",
                        path=path,
                        line=head_chk.policy_line or head_chk.line,
                        column=0,
                        message=(
                            f"Check '{name}' weakened network.policy from 'destroy' to "
                            f"'{head_chk.policy or 'deny (default)'}'."
                        ),
                        fix="Restore 'policy: destroy' so unauthorized egress terminates the microVM.",
                    )
                )

        # Catch wildcard '*' egress even on brand-new checks added in this PR
        for name, head_chk in head_cfg.checks.items():
            if name in base_cfg.checks:
                continue
            if "*" in head_chk.egress:
                findings.append(
                    Finding(
                        rule_id="CG-001a",
                        category="egress-widened",
                        path=path,
                        line=head_chk.egress["*"],
                        column=0,
                        message=f"New check '{name}' declares wildcard network.egress host '*'.",
                        fix="Allowlist only the exact hostnames this check requires.",
                        snippet="- *",
                    )
                )

    return findings


def workflow_has_pwn_request(text: str) -> tuple[bool, int | None]:
    """Detect GitHub Actions `pull_request_target` + PR-head checkout pattern."""
    lines = text.splitlines()
    has_prt = False
    in_on = False
    on_indent = 0

    for raw in lines:
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if indent == 0 and ":" in stripped:
            key, rest = stripped.split(":", 1)
            key = unquote_yaml_scalar(key)
            if key == "on":
                val = rest.strip()
                if "pull_request_target" in val:
                    has_prt = True
                    break
                in_on = True
                on_indent = indent
            else:
                in_on = False
            continue

        if in_on and indent > on_indent:
            if re.match(r"^(?:-\s*)?['\"]?pull_request_target['\"]?\s*(?::|$)", stripped):
                has_prt = True
                break

    if not has_prt:
        return (False, None)

    in_checkout_step = False
    step_indent = 0
    in_with = False
    with_indent = 0

    for lineno, raw in enumerate(lines, start=1):
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if stripped.startswith("- "):
            in_checkout_step = False
            in_with = False
            step_indent = indent
            body = stripped[2:].strip()
            if body.startswith("uses:") and CHECKOUT_USES_RE.search(body):
                in_checkout_step = True
            continue

        if in_checkout_step:
            if indent <= step_indent:
                in_checkout_step = False
                in_with = False
                continue
            if stripped.startswith("uses:"):
                in_with = False
                if CHECKOUT_USES_RE.search(stripped):
                    in_checkout_step = True
                continue
            if stripped.startswith("with:"):
                in_with = True
                with_indent = indent
                continue
            if in_with and indent > with_indent and stripped.startswith("ref:"):
                if PR_HEAD_REF_RE.search(stripped):
                    return (True, lineno)
            elif in_with and indent <= with_indent:
                in_with = False
        elif indent > step_indent and stripped.startswith("uses:") and CHECKOUT_USES_RE.search(stripped):
            in_checkout_step = True
            in_with = False

    return (False, None)


def check_ci_privilege_escalation(
    repo: Path,
    base: str,
    changed_files: list[tuple[str, str]],
    added_lines: dict[str, list[tuple[int, str]]],
) -> list[Finding]:
    """CG-002: Detect PR-delta CI/CD privilege escalations."""
    findings: list[Finding] = []

    for status, path in changed_files:
        if status.startswith("D"):
            continue
        file_added = added_lines.get(path, [])

        if is_workflow_yaml(path):
            # CG-002a: permissions: write-all added in diff
            for lineno, line in file_added:
                if WRITE_ALL_RE.match(line):
                    findings.append(
                        Finding(
                            rule_id="CG-002a",
                            category="workflow-write-all",
                            path=path,
                            line=lineno,
                            column=0,
                            message="Added over-broad 'permissions: write-all' in workflow.",
                            fix="Use least-privilege explicit scopes (e.g., 'permissions: contents: read').",
                            snippet=line.strip(),
                        )
                    )

            # CG-002b: pull_request_target + PR-head checkout (delta only)
            head_text = read_head_file(repo, path)
            if head_text is not None:
                head_vuln, vuln_line = workflow_has_pwn_request(head_text)
                if head_vuln:
                    base_text = read_git_blob(repo, base, path)
                    base_vuln = (
                        workflow_has_pwn_request(base_text)[0]
                        if base_text is not None
                        else False
                    )
                    if not base_vuln:
                        findings.append(
                            Finding(
                                rule_id="CG-002b",
                                category="pwn-request",
                                path=path,
                                line=vuln_line or 1,
                                column=0,
                                message=(
                                    "Workflow combines 'pull_request_target' with checking out "
                                    "untrusted PR head code (pwn-request vulnerability)."
                                ),
                                fix=(
                                    "Switch to 'pull_request' trigger, or avoid checking out "
                                    "github.event.pull_request.head.sha/ref with write permissions."
                                ),
                            )
                        )

        # CG-002c: curl/wget piped to shell in workflows, Dockerfiles, or shell scripts
        if is_workflow_yaml(path) or is_shell_or_dockerfile(path):
            for lineno, line in file_added:
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                if is_workflow_yaml(path) and re.match(r"^(?:-\s+)?name\s*:", stripped):
                    continue
                if PIPE_TO_SHELL_RE.search(line):
                    findings.append(
                        Finding(
                            rule_id="CG-002c",
                            category="pipe-to-shell",
                            path=path,
                            line=lineno,
                            column=0,
                            message="Added remote pipe-to-shell execution (curl/wget piped to interpreter).",
                            fix="Download the artifact, verify its SHA-256 checksum, then execute it.",
                            snippet=line.strip()[:120],
                        )
                    )

    return findings


def line_has_emoji_context(line: str) -> bool:
    for ch in line:
        cp = ord(ch)
        if (
            0x2600 <= cp <= 0x27BF
            or 0x1F300 <= cp <= 0x1FAFF
            or cp == 0xFE0F
            or 0x1F1E6 <= cp <= 0x1F1FF
        ):
            return True
    return False


def is_indic_or_arabic_neighbor(line: str, index: int) -> bool:
    for neighbor in (index - 1, index + 1):
        if 0 <= neighbor < len(line):
            cp = ord(line[neighbor])
            if (
                0x0600 <= cp <= 0x06FF  # Arabic / Persian
                or 0x0900 <= cp <= 0x0DFF  # Devanagari, Bengali, Malayalam, etc.
            ):
                return True
    return False


def escape_invisible(line: str) -> str:
    out: list[str] = []
    for ch in line:
        cp = ord(ch)
        if cp in BIDI_CHARS or cp in ZERO_WIDTH_CHARS:
            out.append(f"\\u{cp:04x}")
        elif 0xE0000 <= cp <= 0xE007F:
            out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    rendered = "".join(out).strip()
    return rendered[:140]


def format_cp_range(codepoints: list[int]) -> str:
    first = min(codepoints)
    last = max(codepoints)
    f_str = f"U+{first:04X}" if first <= 0xFFFF else f"U+{first:X}"
    l_str = f"U+{last:04X}" if last <= 0xFFFF else f"U+{last:X}"
    if first == last:
        return f_str
    return f"{f_str}..{l_str}"


def check_unicode_smuggling(
    added_lines: dict[str, list[tuple[int, str]]],
) -> list[Finding]:
    """CG-003: Detect invisible bidi, Unicode tag, and zero-width chars in added lines."""
    findings: list[Finding] = []

    for path, lines in sorted(added_lines.items()):
        if is_lockfile(path):
            continue
        for lineno, line in lines:
            has_emoji = line_has_emoji_context(line)
            bidi_hits: list[tuple[int, int]] = []
            tag_hits: list[tuple[int, int]] = []
            zw_hits: list[tuple[int, int]] = []

            for idx, ch in enumerate(line):
                cp = ord(ch)
                if cp in BIDI_CHARS:
                    bidi_hits.append((idx + 1, cp))
                elif 0xE0000 <= cp <= 0xE007F:
                    tag_hits.append((idx + 1, cp))
                elif cp in ZERO_WIDTH_CHARS:
                    # Allow UTF-8 BOM only at byte 0 of line 1
                    if cp == 0xFEFF and lineno == 1 and idx == 0:
                        continue
                    # Allow ZWJ inside legitimate emoji sequences
                    if cp == 0x200D and has_emoji:
                        continue
                    # Allow ZWNJ in scripts that legitimately require it
                    if cp == 0x200C and is_indic_or_arabic_neighbor(line, idx):
                        continue
                    zw_hits.append((idx + 1, cp))

            if bidi_hits:
                cps = [cp for _, cp in bidi_hits]
                findings.append(
                    Finding(
                        rule_id="CG-003a",
                        category="bidi-control",
                        path=path,
                        line=lineno,
                        column=bidi_hits[0][0],
                        message=(
                            f"Found {len(bidi_hits)} bidirectional control character(s) "
                            f"({format_cp_range(cps)}) — potential Trojan-Source attack."
                        ),
                        fix="Remove bidirectional override/isolate characters from source and config files.",
                        snippet=escape_invisible(line),
                    )
                )

            if tag_hits:
                cps = [cp for _, cp in tag_hits]
                findings.append(
                    Finding(
                        rule_id="CG-003b",
                        category="unicode-tag-smuggling",
                        path=path,
                        line=lineno,
                        column=tag_hits[0][0],
                        message=(
                            f"Found {len(tag_hits)} invisible Unicode Tag character(s) "
                            f"({format_cp_range(cps)}) — potential hidden prompt injection."
                        ),
                        fix="Remove invisible Unicode Tag characters immediately.",
                        snippet=escape_invisible(line),
                    )
                )

            if zw_hits:
                cps = [cp for _, cp in zw_hits]
                findings.append(
                    Finding(
                        rule_id="CG-003c",
                        category="zero-width-hidden",
                        path=path,
                        line=lineno,
                        column=zw_hits[0][0],
                        message=(
                            f"Found {len(zw_hits)} unexpected zero-width character(s) "
                            f"({format_cp_range(cps)})."
                        ),
                        fix="Remove hidden zero-width characters from code, YAML, and instruction files.",
                        snippet=escape_invisible(line),
                    )
                )

    return findings


def scan_repo(repo: Path, explicit_base: str | None = None) -> tuple[str | None, list[Finding]]:
    base = resolve_base_revision(repo, explicit_base)
    if base is None:
        return (None, [])

    changed_files = get_changed_files(repo, base)
    if not changed_files:
        return (base, [])

    added_lines = get_added_lines(repo, base)

    findings: list[Finding] = []
    findings.extend(check_chainguard_policy(repo, base, changed_files))
    findings.extend(check_ci_privilege_escalation(repo, base, changed_files, added_lines))
    findings.extend(check_unicode_smuggling(added_lines))
    return (base, findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="castle",
        description="PR Trust-Boundary Regression Guard for Chainguard Checks.",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Base git revision to compare against (default: $CHAINGUARD_BASE_REVISION or HEAD~1).",
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Path to the git repository root (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = Path(args.repo).resolve()

    base, findings = scan_repo(repo, args.base)

    if args.json:
        payload = {
            "status": "fail" if findings else "pass",
            "base": base,
            "finding_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
        return 1 if findings else 0

    if base is None:
        print("castle: OK (no base revision to compare)")
        return 0

    if not findings:
        print(f"castle: OK (0 trust-boundary regressions against {base[:12]})")
        return 0

    print(f"castle: FAILED ({len(findings)} trust-boundary regression(s) found)\n")
    for finding in findings:
        print(finding.format_text())
        print()
    print(f"Summary: {len(findings)} error(s). Exit code 1.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
