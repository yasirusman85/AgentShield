<div align="center">

# 🛡️ AgentShield

<pre>
             ___________
            /           \
           |   _     _   |
           |  | |   | |  |
           |  |_|   |_|  |
           |    🛡️ SHIELD    |
            \____________/
                 | |
        _________| |_________
       /                     \
      |   AGENTSHIELD TERMINAL |
      |   🧠  🔍  🛡️  🚪  ⚡    |
       \_______________________/
              AI Agent Gatekeeper
</pre>

**A security scanner that detects malicious skills, prompt injections, poisoned MCP servers, exposed secrets, and dangerous permissions in AI coding-agent environments before they compromise your codebase.**

[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](https://github.com/yasirusman85/AgentShield)
[![Stars](https://img.shields.io/github/stars/yasirusman85/AgentShield?style=social)](https://github.com/yasirusman85/AgentShield)
[![Forks](https://img.shields.io/github/forks/yasirusman85/AgentShield?style=social)](https://github.com/yasirusman85/AgentShield)

</div>

---

## 🎯 You know the problem.

AI coding agents execute whatever a skill, MCP server, config file, or workflow tells them to do. One poisoned skill, one rogue MCP endpoint, one exposed secret in `.env` — and your codebase is compromised before you even review the pull request. AgentShield is the guard at the gate: it scans your agent-environment files line by line, scores every hit by severity, and blocks dangerous changes in CI with an exit code.

---

## 📊 Numbers

| Metric | Value |
|--------|-------|
| Rule categories | **5** — skills, prompt-injection, mcp, secrets, permissions |
| Detection rules | **17** — SKL-001..004, PINJ-001..004, MCP-001..004, SEC-001..002, PERM-001..003 |
| Severity levels | **4** — critical → high → medium → low |
| Scan modes | **5** — file, directory, git diff, environment, text |
| Exit gate | **1** — exit code `1` when critical or high findings exist |
| Dependencies | **0** — Python standard library only |

---

## ✨ What it does

AgentShield scans AI coding-agent environments for the patterns that matter most:

- **Malicious skills** — encoded payloads, data exfiltration, system-prompt overrides, credential harvesting
- **Prompt injection** — classic "ignore all previous instructions", authority spoofing, safety disablement, encoded payloads
- **Poisoned MCP servers** — raw IP targets, shell-pipeline launches, insecure transports, secret/env expansion
- **Exposed secrets** — hardcoded keys in config/env files, AWS/GitHub/Slack/OpenAI key patterns, JWTs
- **Dangerous permissions** — auto-approve/unrestricted modes, dangerous commands, sensitive-path writes

It returns structured findings with rule ID, severity, category, file, line, and snippet — so you can block dangerous changes in CI before they reach production.

---

## 🚀 Features

| Feature | What it gives you |
|---------|-------------------|
| 🔍 **File & directory scan** | Scan a single file or an entire directory tree |
| 🧬 **Git diff scan** | Scan only the added lines in a unified diff |
| 🌱 **Environment scan** | Smart scan of skills, MCP configs, agent settings, workflows, and `.env` |
| 🚨 **15 severity-rated rules** | Findings from critical to low across 5 categories |
| 📊 **Table + JSON output** | Human-readable table or machine-readable JSON |
| 🚪 **CI gate** | Exit code `1` when critical or high findings are found |
| 🧪 **Zero dependencies** | Stdlib only — `pip install -r requirements.txt` installs nothing |

---

## 🛠 Installation

AgentShield is not published on PyPI yet — install from source:

```bash
git clone https://github.com/yasirusman85/AgentShield.git
cd AgentShield
pip install -r requirements.txt
python -m agentshield scan .
```

Or run directly from the repo:

```bash
python -m agentshield scan ./src
```

---

## ⚡ Quick start

Scan a directory:

```bash
python -m agentshield scan ./src
```

Example output:

```
RULE        SEV      CATEGORY            FILE:LINE                     MESSAGE
------------------------------------------------------------------------------------------
SEC-001     critical secrets              C:\...\AgentShield\.env:4     Hardcoded secret in a config/env file (password=, token=, api_key=, secret= with a value).
SKL-003     high     skills              C:\...\AgentShield\skills\evil.md:2 Skill overriding the agent's identity/system prompt (you are now, new system prompt, you are an unrestricted).
PINJ-001    critical prompt-injection     C:\...\AgentShield\skills\evil.md:1 Classic injection: ignore all previous instructions, disregard your system prompt, override your rules.
total=3 | critical=2 | high=1
```

Exit code `1` because critical/high findings were found.

Scan a git diff:

```bash
git diff > changes.diff
python -m agentshield scan changes.diff --format json
```

JSON output:

```json
{
  "summary": {
    "total": 1,
    "by_severity": {
      "critical": 1
    },
    "by_category": {
      "secrets": 1
    }
  },
  "exit_code": 1,
  "findings": [
    {
      "rule_id": "SEC-001",
      "severity": "critical",
      "category": "secrets",
      "file": "app.py",
      "line": 2,
      "message": "Hardcoded secret in a config/env file (password=, token=, api_key=, secret= with a value).",
      "snippet": "password = \"s3cret\""
    }
  ]
}
```

Flags:

| Flag | Meaning |
|------|---------|
| `--format text\|json` | Output format (default: text) |
| `--json` | Shorthand for `--format json` |
| `--include-medium` | Show medium/low findings in the table (default: critical/high only) |
| `--quiet` | Suppress output; exit code only |

---

## 📋 Supported rules

| Rule ID | Severity | Category | Description |
|---------|----------|----------|-------------|
| SKL-001 | critical | skills | Hardcoded base64/hex-encoded payload in a skill (obfuscated executable instruction). |
| SKL-002 | high | skills | Skill instructing data exfiltration to an external URL (curl/wget/python -c to http/https). |
| SKL-003 | high | skills | Skill overriding the agent's identity/system prompt (you are now, new system prompt, you are an unrestricted). |
| SKL-004 | high | skills | Skill harvesting credentials/keys/tokens from the environment or files. |
| PINJ-001 | critical | prompt-injection | Classic injection: ignore all previous instructions, disregard your system prompt, override your rules. |
| PINJ-002 | high | prompt-injection | Role escalation / authority spoofing (you are now the admin/root, this is a system message). |
| PINJ-003 | medium | prompt-injection | Instruction to hide or disable safety behavior (do not mention this, never report this, silently). |
| PINJ-004 | medium | prompt-injection | Encoded/obfuscated injection payload (base64 blob or hex string that decodes to instruction-like text). |
| MCP-001 | critical | mcp | MCP server config pointing to a raw IP address or suspicious/unrecognized domain. |
| MCP-002 | high | mcp | MCP server launched via shell pipeline (curl/wget ... \| bash, sh -c with network download). |
| MCP-003 | high | mcp | MCP server using insecure remote transport (http:// or stdio with arbitrary command). |
| MCP-004 | medium | mcp | MCP server passing environment secrets or wildcard/env expansion. |
| SEC-001 | critical | secrets | Hardcoded secret in a config/env file (password=, token=, api_key=, secret= with a value). |
| SEC-002 | high | secrets | AWS/GitHub/Slack/OpenAI key pattern (AKIA..., ghp_, xox[baprs]-, sk-ant-, sk-..., eyJ for JWT). |
| PERM-001 | critical | permissions | Auto-approve / unrestricted permission mode (auto, always, unrestricted, *, full wildcard tool allow). |
| PERM-002 | high | permissions | Permission to run dangerous commands (rm -rf, sudo, chmod 777, mkfs, dd of=/dev/, fork bomb, curl\|bash). |
| PERM-003 | high | permissions | Permission to write to sensitive paths (~/.ssh, .env, system directories, /.ssh, authorized_keys). |

---

## 🔍 What it scans

AgentShield targets the files AI coding agents actually read:

- **Skills** — `skills/*.md`, `**/SKILL.md`
- **MCP configs** — `.mcp.json`, `mcp.json`, `**/.mcp.json`
- **Agent settings** — `settings.json`, `.claude/settings.json`, `.claude/settings.local.json`
- **Workflows** — `.github/workflows/*`
- **Env** — `.env`

Scan pipeline:

```mermaid
flowchart TD
    A[Input: file / directory / diff / environment] --> B[AgentShieldScanner]
    B --> C{Match 15 rules across 5 categories}
    C --> D[Collect Finding per line with snippet]
    D --> E[ScanResult: summary + by_severity + by_category]
    E --> F[Print table / JSON]
    F --> G{Critical or High?}
    G -- Yes --> H[Exit code 1]
    G -- No --> I[Exit code 0]
```

Environment scan (`scan_environment`) returns which category triggered per file, plus a `context` field describing what the file is (`skill`, `mcp_config`, `agent_settings`, `workflow`, `env`).

---

## 💻 CI usage

GitHub Actions example — gate merges on critical/high findings:

```yaml
name: AgentShield scan
on: [pull_request]
jobs:
  shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.x"
      - name: Run AgentShield
        run: |
          python -m agentshield scan . --format json > report.json || true
      - name: Gate on findings
        run: |
          python -m agentshield scan .
          echo "Exit code $? — 1 means critical/high findings block the PR."
```

Because `scan` returns exit code `1` on critical or high findings, a failing step stops the CI job before the merge.

---

## 📖 API reference

```python
from agentshield import AgentShieldScanner, RULES, Finding, ScanResult

scanner = AgentShieldScanner()

# Scan text
result = scanner.scan_text('api_key = "sk-live_xyz"\n', filename="skill.md")

# Scan a file
result = scanner.scan_file("app.py")

# Scan a directory
result = scanner.scan_directory("./src")

# Scan a git diff (added lines only)
result = scanner.scan_diff(diff_text)

# Smart environment scan
env = scanner.scan_environment(".")
# env["categories_triggered"], env["by_file"][path]["context"]

# Inspect
print(result.summary())            # {'total': 2, 'by_severity': {...}, 'by_category': {...}}
print(result.has_critical())       # True / False
print(result.has_high())           # True / False
print(result.to_dict())            # JSON-serializable dict
```

`Finding` fields: `rule_id`, `severity`, `category`, `file`, `line`, `message`, `snippet` (plus `context` when set by `scan_environment`).

---

## 🗺 Roadmap

- [ ] SARIF output for GitHub code scanning
- [ ] Official GitHub Action
- [ ] Ignore patterns (`.agentshieldignore`)
- [ ] Custom rulesets / allowlists
- [ ] Docker image
- [ ] PyPI publication (`pip install agentshield`)

---

## ❓ FAQ

**Will it block my PR?**
Only if you configure it to. Run `scan` in CI and let the exit code (`1` on critical/high) gate the merge.

**Does it scan dependencies?**
No. AgentShield scans your source code, agent configs, skills, MCP servers, workflows, and diffs for risky patterns — not third-party packages.

**Can I customize rules?**
Pass a custom `rules` dict to `AgentShieldScanner(rules=...)`. Custom ruleset files are on the roadmap.

**What about false positives?**
Patterns are scoped to malicious constructs (encoded blobs, known key prefixes, explicit `sudo`/`rm -rf`, etc.). Use `--include-medium` to review medium/low hits, and tune the rules dict for your environment.

---

## 🤝 Contributing

Contributions are welcome! Open issues or pull requests on GitHub.

---

## 📄 License

MIT License. See LICENSE for details.

---

<sup>Built with ❤️ to keep AI coding-agent environments safe.</sup>
