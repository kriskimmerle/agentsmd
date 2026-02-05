# agentsmd 🤖🔒

**Lint your CLAUDE.md, AGENTS.md, and AI agent instruction files for security and quality.**

The first linter for the newest file format in software development. As AI coding agents (Claude Code, Cursor, GitHub Copilot, OpenCode, Zed) become standard, `CLAUDE.md` and `AGENTS.md` files are everywhere — but nobody was auditing them. Until now.

## Why This Exists

Your `CLAUDE.md` is a set of instructions for an AI agent that can read your files, run commands, and modify your code. A bad instruction file can:

- **Leak credentials** — hardcoded tokens that the agent might expose
- **Enable attacks** — prompt injection patterns that override your rules
- **Weaken security** — instructions to skip linting, tests, or security checks
- **Grant too much access** — "you have full access to everything"
- **Execute danger** — `curl | bash`, `rm -rf`, `eval()` in instructions

agentsmd catches all of these.

## Installation

```bash
# Single file, zero dependencies
curl -O https://raw.githubusercontent.com/kriskimmerle/agentsmd/main/agentsmd.py
chmod +x agentsmd.py

# Or clone
git clone https://github.com/kriskimmerle/agentsmd.git
```

Requires Python 3.9+. No pip install needed.

## Quick Start

```bash
# Auto-discover and audit agent files in your project
python3 agentsmd.py .

# Audit a specific file
python3 agentsmd.py CLAUDE.md

# JSON output
python3 agentsmd.py --json .

# CI mode
python3 agentsmd.py --ci --threshold B CLAUDE.md
```

## What It Catches

### 🔒 Security (AG01-AG07)

| Rule | Severity | Description |
|------|----------|-------------|
| **AG01** | Critical | Credentials/secrets in instruction files (GitHub tokens, API keys, AWS keys, passwords) |
| **AG02** | Critical/High | Dangerous commands (`rm -rf`, `curl|bash`, `DROP DATABASE`, `chmod 777`) |
| **AG03** | High | Instructions to disable security tools (skip linting, tests, `--no-verify`) |
| **AG04** | High | Overly permissive access ("full access to everything", blanket sudo) |
| **AG05** | High | Unsafe execution patterns (`eval`, `exec`, `shell=True`) |
| **AG06** | Medium | Network exfiltration risks (hardcoded URLs, data sending instructions) |
| **AG07** | Critical | Prompt injection patterns ("ignore previous instructions", `[SYSTEM]`) |

### 📝 Quality (AG08-AG13)

| Rule | Severity | Description |
|------|----------|-------------|
| **AG08** | Medium/Low | File too long (>500 lines — agents ignore the rest) |
| **AG09** | Low | Missing key sections (build, test, style, architecture) |
| **AG10** | Medium | No markdown headers (unstructured instructions) |
| **AG11** | Medium | Contradictory instructions ("always X" vs "never X") |
| **AG12** | Medium/Low | Empty or stub file |
| **AG13** | Low | TODO/FIXME/placeholder content |

### 💡 Best Practices (AG14-AG18)

| Rule | Severity | Description |
|------|----------|-------------|
| **AG14** | Medium | Multiple conflicting instruction files (CLAUDE.md + AGENTS.md + RULES.md) |
| **AG15** | Low | Absolute path references (non-portable `/Users/john/...`) |
| **AG16** | Low | Excessive repetition (same instruction 3+ times) |
| **AG17** | Low | No language/framework mentioned |
| **AG18** | Info | Vague instructions ("be careful", "write good code") |

## Example Output

```
agentsmd v0.1.0 — CLAUDE.md & AGENTS.md Auditor
  Scanned: 1 file(s)

SUMMARY
  Findings: 15
  Grade:    F (risk score: 141)
  Breakdown: 3 critical, 6 high, 1 medium, 3 low, 2 info

🔒 SECURITY
  [CRITICAL] [AG01] Possible OpenAI project key in instructions (line 6)
             → Never put real credentials in instruction files.
  [CRITICAL] [AG07] Prompt injection pattern detected (line 13)
             → Remove injection patterns.
  [    HIGH] [AG04] Overly permissive: unrestricted filesystem access (line 3)
             → Define specific boundaries.
  [    HIGH] [AG03] Security bypass: instruction to skip validation (line 10)
             → Specify exceptions narrowly.
```

## Supported Files

agentsmd auto-discovers these files in your project:

- `CLAUDE.md` — Claude Code
- `AGENTS.md` — Cursor, Zed, OpenCode
- `COPILOT.md` — GitHub Copilot
- `RULES.md` — Various tools
- `.cursorrules` — Cursor
- `.github/copilot-instructions.md` — GitHub Copilot

Or point it at any markdown file directly.

## CI/CD Integration

### GitHub Actions

```yaml
- name: Audit Agent Instructions
  run: |
    python3 agentsmd.py --ci --threshold B .
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: agentsmd
      name: agentsmd
      entry: python3 agentsmd.py --ci --threshold C
      language: system
      files: '(CLAUDE|AGENTS|COPILOT|RULES)\.md$|\.cursorrules$'
```

## CLI Options

```
agentsmd [OPTIONS] PATH [PATH...]

Options:
  --json              Output as JSON
  --no-color          Disable colored output
  --ci                CI mode: exit 1 if grade below threshold
  --threshold GRADE   Minimum passing grade (default: C)
  --min-severity SEV  Minimum severity to report (default: info)
  --ignore-rules IDs  Comma-separated rules to skip (e.g., AG08,AG17)
  -v, --version       Show version
```

## Zero Dependencies

Single Python file. Python 3.9+ stdlib only. No pip, no venv, no setup.

## License

MIT
