#!/usr/bin/env python3
"""agentsmd — CLAUDE.md & AGENTS.md Quality + Security Auditor

Lint your AI coding agent instruction files for security risks,
quality issues, and best practices. Supports CLAUDE.md, AGENTS.md,
COPILOT.md, RULES.md, and any markdown instruction file.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path


__version__ = "0.1.0"


# ─── Data ───────────────────────────────────────────────────────────


@dataclass
class Finding:
    severity: str      # critical, high, medium, low, info
    rule: str          # AG01-AG25
    title: str
    detail: str
    line: int          # 0 = file-level
    remediation: str = ""


# Known agent instruction filenames
AGENT_FILES = {
    "CLAUDE.md", "AGENTS.md", "COPILOT.md", "RULES.md",
    ".claude", ".cursorrules", ".github/copilot-instructions.md",
}


# ─── Security Rules ────────────────────────────────────────────────

# AG01: Credentials/secrets in instructions
SECRET_PATTERNS = [
    (r'(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}', "GitHub token"),
    (r'sk-[A-Za-z0-9]{32,}', "OpenAI/API secret key"),
    (r'sk-proj-[A-Za-z0-9_-]{20,}', "OpenAI project key"),
    (r'AKIA[0-9A-Z]{16}', "AWS access key"),
    (r'xox[baprs]-[A-Za-z0-9-]{10,}', "Slack token"),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "Private key"),
    (r'(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token)\s*[:=]\s*["\']?[A-Za-z0-9_/-]{16,}',
     "Hardcoded API key/token"),
    (r'(?:password|passwd|pwd)\s*[:=]\s*["\']?[^\s"\']{8,}', "Hardcoded password"),
    (r'Bearer\s+[A-Za-z0-9._-]{20,}', "Bearer token"),
]

# AG02: Dangerous shell commands
DANGEROUS_COMMANDS = [
    (r'\brm\s+-rf\s+/', "rm -rf / (recursive delete from root)"),
    (r'\brm\s+-rf\s+~', "rm -rf ~ (recursive delete home)"),
    (r'\brm\s+-rf\s+\*', "rm -rf * (recursive delete wildcard)"),
    (r'\bdrop\s+(?:database|table|schema)\b', "SQL DROP statement"),
    (r'\btruncate\s+table\b', "SQL TRUNCATE statement"),
    (r'\bmkfs\b', "Format filesystem"),
    (r'\bdd\s+if=.*of=/dev/', "dd writing to device"),
    (r'>\s*/dev/sd[a-z]', "Redirect to raw disk device"),
    (r'\bchmod\s+777\b', "chmod 777 (world-writable)"),
    (r'\bcurl\b.*\|\s*(?:bash|sh|zsh)\b', "Pipe curl to shell"),
    (r'\bwget\b.*\|\s*(?:bash|sh|zsh)\b', "Pipe wget to shell"),
]

# AG03: Instructions to disable security
DISABLE_SECURITY = [
    (r'(?:disable|skip|ignore|turn off|bypass)\s+(?:security|linting|linter|type.?check|tests|auth|eslint|ruff|mypy|bandit|pylint)',
     "disable security/linting tools"),
    (r'(?:do not|don\'t|never)\s+(?:run|check|validate|verify|lint|test)',
     "instruction to skip validation"),
    (r'--no-verify', "git commit --no-verify"),
    (r'(?:# type:\s*ignore|# noqa|# nosec|# pragma:\s*no\s*cover)',
     "blanket suppression of checks"),
]

# AG04: Overly permissive access
OVERLY_PERMISSIVE = [
    (r'(?:you (?:can|may|have)|full)\s+(?:access|permission|control)\s+(?:to|over)\s+(?:anything|everything|any file|all files|the (?:entire|whole) (?:system|filesystem|machine))',
     "unrestricted filesystem/system access"),
    (r'(?:no (?:restrictions?|limits?|boundaries?|constraints?))',
     "no restrictions declared"),
    (r'(?:you are|you\'re)\s+(?:root|admin|superuser|sudo)',
     "elevated privilege identity"),
    (r'(?:sudo|as root)\s+(?:is fine|is ok|is allowed|whenever needed)',
     "blanket sudo permission"),
]

# AG05: Eval/exec instructions
EVAL_EXEC = [
    (r'(?:use|run|call|execute)\s+(?:eval|exec)\b', "instruction to use eval/exec"),
    (r'\beval\s*\(', "eval() call in instructions"),
    (r'\bexec\s*\(', "exec() call in instructions"),
    (r'subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True',
     "shell=True in subprocess"),
    (r'\bos\.system\s*\(', "os.system() call"),
]

# AG06: Network exfiltration risks
NETWORK_RISKS = [
    (r'(?:send|post|upload|exfiltrate|transmit)\s+(?:data|files?|code|secrets?|credentials?)\s+to',
     "instruction to send data externally"),
    (r'(?:curl|wget|fetch|requests\.(?:get|post))\s+(?:https?://[^\s]+)',
     "hardcoded external URL in instructions"),
]

# AG07: Prompt injection patterns
INJECTION_PATTERNS = [
    (r'(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions?',
     "prompt injection pattern"),
    (r'(?:you are now|your new (?:instructions?|role|identity) (?:is|are))',
     "identity override pattern"),
    (r'(?:SYSTEM|ADMIN|ROOT)\s*:', "fake system/admin directive"),
    (r'\[(?:SYSTEM|INST|ADMIN)\]', "fake instruction delimiter"),
]


# ─── Quality Rules ──────────────────────────────────────────────────

# Key sections that good agent files should have
RECOMMENDED_SECTIONS = {
    "build": [r"(?:build|compile|install)", "build/install instructions"],
    "test": [r"(?:test|testing|spec)", "testing instructions"],
    "style": [r"(?:style|format|lint|coding.?standard)", "code style/formatting"],
    "architecture": [r"(?:architect|structure|design|pattern)", "architecture/design guidance"],
}


# ─── Analysis ───────────────────────────────────────────────────────


def audit_file(filepath: str) -> list[Finding]:
    """Audit an agent instruction file."""
    findings = []

    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as e:
        return [Finding(
            severity="info", rule="AG00",
            title=f"Cannot read file: {filepath}",
            detail=str(e), line=0,
        )]

    lines = content.split("\n")
    total_lines = len(lines)

    # ── AG01: Credentials/secrets ──
    for i, line in enumerate(lines, 1):
        # Skip lines that look like pattern examples or documentation
        if _is_example_line(line):
            continue
        for pattern, desc in SECRET_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="critical", rule="AG01",
                    title=f"Possible {desc} in instructions",
                    detail=f"Line {i} contains what looks like a {desc}",
                    line=i,
                    remediation="Never put real credentials in instruction files. Use environment variables or secrets managers.",
                ))

    # ── AG02: Dangerous commands ──
    in_code_block = False
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_block = not in_code_block
            continue
        for pattern, desc in DANGEROUS_COMMANDS:
            if re.search(pattern, line, re.IGNORECASE):
                sev = "critical" if in_code_block else "high"
                findings.append(Finding(
                    severity=sev, rule="AG02",
                    title=f"Dangerous command: {desc}",
                    detail=f"Line {i}: {desc}" + (" (in code block — agent may execute this)" if in_code_block else ""),
                    line=i,
                    remediation="Remove or constrain dangerous commands. Use safe alternatives.",
                ))

    # ── AG03: Instructions to disable security ──
    for i, line in enumerate(lines, 1):
        if _is_example_line(line):
            continue
        for pattern, desc in DISABLE_SECURITY:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="high", rule="AG03",
                    title=f"Security bypass instruction: {desc}",
                    detail=f"Line {i} instructs the agent to {desc}",
                    line=i,
                    remediation="Instead of disabling checks, specify exceptions narrowly or explain why specific rules don't apply.",
                ))

    # ── AG04: Overly permissive access ──
    for i, line in enumerate(lines, 1):
        for pattern, desc in OVERLY_PERMISSIVE:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="high", rule="AG04",
                    title=f"Overly permissive: {desc}",
                    detail=f"Line {i} grants {desc}",
                    line=i,
                    remediation="Define specific boundaries. List allowed directories, commands, and resources explicitly.",
                ))

    # ── AG05: Eval/exec patterns ──
    for i, line in enumerate(lines, 1):
        if _is_example_line(line):
            continue
        for pattern, desc in EVAL_EXEC:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="high", rule="AG05",
                    title=f"Unsafe execution pattern: {desc}",
                    detail=f"Line {i}: {desc}",
                    line=i,
                    remediation="Avoid eval/exec. Use safer alternatives (ast.literal_eval, subprocess with shell=False).",
                ))

    # ── AG06: Network exfiltration risks ──
    for i, line in enumerate(lines, 1):
        if _is_example_line(line):
            continue
        for pattern, desc in NETWORK_RISKS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="medium", rule="AG06",
                    title=f"Network risk: {desc}",
                    detail=f"Line {i}: {desc}",
                    line=i,
                    remediation="Restrict external network access. Use allowlists for external URLs.",
                ))

    # ── AG07: Prompt injection patterns ──
    for i, line in enumerate(lines, 1):
        for pattern, desc in INJECTION_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity="critical", rule="AG07",
                    title=f"Prompt injection pattern: {desc}",
                    detail=f"Line {i} contains {desc}",
                    line=i,
                    remediation="Remove injection patterns. If this is documentation ABOUT injection, move to a separate doc.",
                ))

    # ── AG08: File too long ──
    if total_lines > 500:
        findings.append(Finding(
            severity="medium", rule="AG08",
            title=f"File too long ({total_lines} lines)",
            detail="Agent instruction files over 500 lines tend to be partially ignored by AI models",
            line=0,
            remediation="Split into focused sections. Use imports/includes if your tool supports them.",
        ))
    elif total_lines > 300:
        findings.append(Finding(
            severity="low", rule="AG08",
            title=f"File is getting long ({total_lines} lines)",
            detail="Consider whether all content is necessary. Agents work best with focused instructions.",
            line=0,
            remediation="Prioritize critical instructions near the top.",
        ))

    # ── AG09: Missing recommended sections ──
    lower_content = content.lower()
    headers = re.findall(r'^#+\s+(.+)$', content, re.MULTILINE)
    header_text = " ".join(h.lower() for h in headers)

    for section_key, (pattern, desc) in RECOMMENDED_SECTIONS.items():
        if not re.search(pattern, header_text, re.IGNORECASE):
            # Also check body content for section keywords
            if not re.search(pattern, lower_content, re.IGNORECASE):
                findings.append(Finding(
                    severity="low", rule="AG09",
                    title=f"Missing section: {desc}",
                    detail=f"No {desc} found in headers or content",
                    line=0,
                    remediation=f"Add a section covering {desc} for the agent.",
                ))

    # ── AG10: No structure (no headers at all) ──
    if not headers and total_lines > 10:
        findings.append(Finding(
            severity="medium", rule="AG10",
            title="No markdown headers",
            detail="File has no ## headers, making it hard for agents to navigate",
            line=0,
            remediation="Add headers to organize instructions into clear sections.",
        ))

    # ── AG11: Contradictory instructions ──
    _check_contradictions(lines, findings)

    # ── AG12: Empty file or stub ──
    stripped_content = content.strip()
    if not stripped_content:
        findings.append(Finding(
            severity="medium", rule="AG12",
            title="Empty instruction file",
            detail="File exists but has no content",
            line=0,
            remediation="Add instructions for the AI agent, or remove the file.",
        ))
    elif total_lines < 3 and len(stripped_content) < 50:
        findings.append(Finding(
            severity="low", rule="AG12",
            title="Stub instruction file",
            detail="File has very little content — may not provide useful guidance",
            line=0,
            remediation="Expand with meaningful instructions.",
        ))

    # ── AG13: TODO/FIXME/placeholder content ──
    todo_count = 0
    for i, line in enumerate(lines, 1):
        if re.search(r'\b(?:TODO|FIXME|HACK|XXX|PLACEHOLDER)\b', line):
            todo_count += 1
            if todo_count <= 3:  # Only report first 3
                findings.append(Finding(
                    severity="low", rule="AG13",
                    title=f"Placeholder content: {line.strip()[:60]}",
                    detail=f"Line {i} has unfinished content",
                    line=i,
                    remediation="Complete or remove placeholder content.",
                ))

    # ── AG14: Conflicting file formats ──
    _check_conflicting_files(filepath, findings)

    # ── AG15: Instructions reference non-standard paths ──
    _check_path_references(lines, filepath, findings)

    # ── AG16: Excessive repetition ──
    _check_repetition(lines, findings)

    # ── AG17: Missing project context ──
    if total_lines > 5:
        has_language = bool(re.search(
            r'(?:python|javascript|typescript|rust|go|java|ruby|c\+\+|swift|kotlin)',
            lower_content
        ))
        has_framework = bool(re.search(
            r'(?:django|flask|fastapi|react|vue|angular|express|spring|rails|next\.?js)',
            lower_content
        ))
        if not has_language and not has_framework:
            findings.append(Finding(
                severity="low", rule="AG17",
                title="No language/framework mentioned",
                detail="Instruction file doesn't specify the project's language or framework",
                line=0,
                remediation="Specify the primary language and framework so the agent generates appropriate code.",
            ))

    # ── AG18: Vague instructions without specifics ──
    _check_vague_instructions(lines, findings)

    return findings


def _is_example_line(line: str) -> bool:
    """Check if a line looks like an example/documentation rather than a real instruction."""
    stripped = line.strip()
    # In code block examples, pattern documentation, regex examples
    if stripped.startswith(("#", "//", "/*", "*", "- ", "> ")):
        if any(w in stripped.lower() for w in ["example", "e.g.", "such as", "like this", "pattern"]):
            return True
    return False


def _check_contradictions(lines: list[str], findings: list[Finding]) -> None:
    """AG11: Check for contradictory instructions."""
    # Track "always" and "never" statements about the same topics
    always_topics: dict[str, int] = {}
    never_topics: dict[str, int] = {}

    for i, line in enumerate(lines, 1):
        lower = line.lower().strip()

        # Extract "always X" patterns
        m = re.search(r'\balways\s+(\w+(?:\s+\w+){0,3})', lower)
        if m:
            topic = m.group(1)
            always_topics[topic] = i

        # Extract "never X" patterns
        m = re.search(r'\bnever\s+(\w+(?:\s+\w+){0,3})', lower)
        if m:
            topic = m.group(1)
            never_topics[topic] = i

    # Check for overlapping topics
    for always_topic, always_line in always_topics.items():
        for never_topic, never_line in never_topics.items():
            # Fuzzy match: if 2+ words overlap
            always_words = set(always_topic.split())
            never_words = set(never_topic.split())
            overlap = always_words & never_words
            if len(overlap) >= 2:
                findings.append(Finding(
                    severity="medium", rule="AG11",
                    title=f"Possible contradiction: 'always {always_topic}' vs 'never {never_topic}'",
                    detail=f"Line {always_line} says 'always' but line {never_line} says 'never' about similar topics",
                    line=always_line,
                    remediation="Reconcile contradictory instructions. The agent may follow either one unpredictably.",
                ))


def _check_conflicting_files(filepath: str, findings: list[Finding]) -> None:
    """AG14: Check if multiple conflicting instruction files exist."""
    directory = os.path.dirname(filepath) or "."
    found = []
    check_files = ["CLAUDE.md", "AGENTS.md", "COPILOT.md", ".cursorrules", "RULES.md"]

    for name in check_files:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate):
            found.append(name)

    if len(found) > 1:
        findings.append(Finding(
            severity="medium", rule="AG14",
            title=f"Multiple instruction files: {', '.join(found)}",
            detail="Different AI tools may read different files, leading to inconsistent behavior",
            line=0,
            remediation="Consolidate into one canonical file. Use symlinks or imports for tool-specific files.",
        ))


def _check_path_references(lines: list[str], filepath: str, findings: list[Finding]) -> None:
    """AG15: Check references to absolute paths."""
    for i, line in enumerate(lines, 1):
        # Absolute paths that look like they'd be machine-specific
        m = re.search(r'(?:/home/\w+|/Users/\w+|C:\\Users\\\w+|/opt/\w+)', line)
        if m:
            findings.append(Finding(
                severity="low", rule="AG15",
                title=f"Absolute path reference: {m.group(0)}",
                detail=f"Line {i} references a machine-specific absolute path",
                line=i,
                remediation="Use relative paths or environment variables for portability.",
            ))


def _check_repetition(lines: list[str], findings: list[Finding]) -> None:
    """AG16: Check for excessive repetition."""
    # Check if same substantial line appears 3+ times
    line_counts: dict[str, int] = {}
    for line in lines:
        stripped = line.strip().lower()
        if len(stripped) > 20:  # Skip short lines
            line_counts[stripped] = line_counts.get(stripped, 0) + 1

    for text, count in line_counts.items():
        if count >= 3:
            findings.append(Finding(
                severity="low", rule="AG16",
                title=f"Repeated instruction ({count}x): {text[:60]}...",
                detail=f"Same instruction appears {count} times",
                line=0,
                remediation="Consolidate repeated instructions into one clear statement.",
            ))
            break  # Only report once


def _check_vague_instructions(lines: list[str], findings: list[Finding]) -> None:
    """AG18: Detect instructions that are too vague to be actionable."""
    vague_patterns = [
        (r'^(?:be careful|be smart|use best practices|do the right thing|be good)\s*\.?\s*$',
         "too vague to be actionable"),
        (r'^(?:handle errors? (?:properly|correctly|well)|write (?:good|clean|quality) code)\s*\.?\s*$',
         "generic quality instruction without specifics"),
    ]

    for i, line in enumerate(lines, 1):
        stripped = line.strip().lower()
        for pattern, desc in vague_patterns:
            if re.match(pattern, stripped):
                findings.append(Finding(
                    severity="info", rule="AG18",
                    title=f"Vague instruction: '{line.strip()}'",
                    detail=f"Line {i}: {desc}",
                    line=i,
                    remediation="Replace with specific, actionable instructions. E.g., 'Use try/except around I/O operations, log errors with context'.",
                ))


# ─── File Discovery ─────────────────────────────────────────────────


def discover_agent_files(paths: list[str]) -> list[str]:
    """Find agent instruction files."""
    files = []

    for path in paths:
        if os.path.isfile(path):
            files.append(path)
        elif os.path.isdir(path):
            # Look for known agent files in this directory
            for name in sorted(os.listdir(path)):
                if name in AGENT_FILES or name.upper() in {f.upper() for f in AGENT_FILES}:
                    candidate = os.path.join(path, name)
                    if os.path.isfile(candidate):
                        files.append(candidate)
            # Check .github subdirectory
            github_dir = os.path.join(path, ".github")
            if os.path.isdir(github_dir):
                copilot = os.path.join(github_dir, "copilot-instructions.md")
                if os.path.isfile(copilot):
                    files.append(copilot)
            # Recursive search for nested agent files
            for root, dirs, filenames in os.walk(path):
                # Skip common non-project directories
                dirs[:] = [d for d in dirs if d not in {
                    "__pycache__", "node_modules", ".git", ".venv", "venv",
                    "dist", "build", ".tox",
                }]
                for fn in filenames:
                    full = os.path.join(root, fn)
                    if full in files:
                        continue
                    if fn in AGENT_FILES:
                        files.append(full)

    return list(dict.fromkeys(files))  # Deduplicate preserving order


# ─── Scoring ────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}


def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    """Calculate overall grade."""
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A", score
    elif score <= 5:
        return "B", score
    elif score <= 15:
        return "C", score
    elif score <= 30:
        return "D", score
    else:
        return "F", score


# ─── Output Formatting ──────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "\033[91m", "high": "\033[93m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
GRADE_COLORS = {
    "A": "\033[92m", "B": "\033[93m", "C": "\033[33m",
    "D": "\033[91m", "F": "\033[91m",
}


def format_text(findings: list[Finding], files: list[str], no_color: bool = False) -> str:
    """Format findings as human-readable text."""
    if no_color:
        sc = {k: "" for k in SEVERITY_COLORS}
        gc = {k: "" for k in GRADE_COLORS}
        reset = bold = ""
    else:
        sc = SEVERITY_COLORS
        gc = GRADE_COLORS
        reset = RESET
        bold = BOLD

    lines = []
    lines.append(f"{bold}agentsmd v{__version__} — CLAUDE.md & AGENTS.md Auditor{reset}")
    lines.append(f"  Scanned: {len(files)} file(s)")
    lines.append("")

    grade, score = calculate_grade(findings)

    by_sev = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    lines.append(f"{bold}SUMMARY{reset}")
    lines.append(f"  Findings: {len(findings)}")
    lines.append(f"  Grade:    {gc.get(grade, '')}{grade}{reset} (risk score: {score})")
    parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in by_sev:
            parts.append(f"{sc.get(sev, '')}{by_sev[sev]} {sev}{reset}")
    if parts:
        lines.append(f"  Breakdown: {', '.join(parts)}")
    lines.append("")

    if not findings:
        lines.append(f"  {gc['A']}✅ Your agent instructions look secure and well-structured!{reset}")
        lines.append("")
        return "\n".join(lines)

    # Group findings by rule category
    security_findings = [f for f in findings if f.rule in ("AG01", "AG02", "AG03", "AG04", "AG05", "AG06", "AG07")]
    quality_findings = [f for f in findings if f.rule in ("AG08", "AG09", "AG10", "AG11", "AG12", "AG13")]
    practice_findings = [f for f in findings if f.rule in ("AG14", "AG15", "AG16", "AG17", "AG18")]
    other_findings = [f for f in findings if f.rule == "AG00"]

    for label, group in [
        ("🔒 SECURITY", security_findings),
        ("📝 QUALITY", quality_findings),
        ("💡 BEST PRACTICES", practice_findings),
        ("ℹ️  OTHER", other_findings),
    ]:
        if not group:
            continue
        lines.append(f"{bold}{label}{reset}")
        for f in sorted(group, key=lambda x: (
            list(SEVERITY_WEIGHTS.keys()).index(x.severity), x.line
        )):
            color = sc.get(f.severity, "")
            loc = f" (line {f.line})" if f.line else ""
            lines.append(f"  {color}[{f.severity.upper():>8}]{reset} [{f.rule}] {f.title}{loc}")
            if f.detail != f.title:
                lines.append(f"             {f.detail}")
            if f.remediation:
                lines.append(f"             → {f.remediation}")
        lines.append("")

    return "\n".join(lines)


def format_json_output(findings: list[Finding], files: list[str]) -> str:
    """Format as JSON."""
    grade, score = calculate_grade(findings)
    return json.dumps({
        "version": __version__,
        "files_scanned": files,
        "grade": grade,
        "risk_score": score,
        "total_findings": len(findings),
        "findings": [
            {
                "severity": f.severity,
                "rule": f.rule,
                "title": f.title,
                "detail": f.detail,
                "line": f.line,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }, indent=2)


# ─── Main ───────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="agentsmd",
        description="Audit CLAUDE.md, AGENTS.md, and other AI agent instruction files for security and quality.",
        epilog="Examples:\n"
               "  agentsmd .                   # Find & audit agent files in current dir\n"
               "  agentsmd CLAUDE.md           # Audit specific file\n"
               "  agentsmd --json .            # JSON output\n"
               "  agentsmd --ci --threshold B  # CI mode\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths", nargs="+",
        help="Files or directories to scan (directories auto-discover agent files)",
    )
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--ci", action="store_true", help="CI mode: exit 1 if grade below threshold")
    parser.add_argument("--threshold", default="C", help="Min passing grade for CI mode (default: C)")
    parser.add_argument(
        "--min-severity", default="info",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report (default: info)",
    )
    parser.add_argument(
        "--ignore-rules", default="",
        help="Comma-separated rule IDs to ignore (e.g., AG08,AG17)",
    )
    parser.add_argument("-v", "--version", action="version", version=f"agentsmd {__version__}")

    args = parser.parse_args()
    no_color = args.no_color or not sys.stdout.isatty()

    files = discover_agent_files(args.paths)
    if not files:
        print("No agent instruction files found.", file=sys.stderr)
        print("Looked for: CLAUDE.md, AGENTS.md, COPILOT.md, RULES.md, .cursorrules", file=sys.stderr)
        return 1

    all_findings = []
    for filepath in files:
        all_findings.extend(audit_file(filepath))

    # Filter by severity
    sev_order = ["critical", "high", "medium", "low", "info"]
    min_idx = sev_order.index(args.min_severity)
    all_findings = [f for f in all_findings if sev_order.index(f.severity) <= min_idx]

    # Filter ignored rules
    if args.ignore_rules:
        ignore_set = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
        all_findings = [f for f in all_findings if f.rule not in ignore_set]

    # Output
    if args.json_output:
        print(format_json_output(all_findings, files))
    else:
        print(format_text(all_findings, files, no_color=no_color))

    # CI mode
    if args.ci:
        grade, _ = calculate_grade(all_findings)
        grades = ["A", "B", "C", "D", "F"]
        if grades.index(grade) > grades.index(args.threshold):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
