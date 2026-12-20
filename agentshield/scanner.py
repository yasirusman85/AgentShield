import os
import re

from .rules import RULES

SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv"}
SCAN_EXTENSIONS = (
    ".py",
    ".js",
    ".ts",
    ".json",
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".env",
    ".sh",
    ".bash",
    ".toml",
    ".cfg",
    ".ini",
)


class Finding:
    def __init__(self, rule_id, severity, category, file, line, message, snippet, context=None):
        self.rule_id = rule_id
        self.severity = severity
        self.category = category
        self.file = file
        self.line = line
        self.message = message
        self.snippet = snippet
        self.context = context

    def to_dict(self):
        data = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
        }
        if self.context is not None:
            data["context"] = self.context
        return data


class ScanResult:
    def __init__(self, findings):
        self.findings = findings

    def to_dict(self):
        return {
            "total": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self):
        counts = {}
        cats = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            cats[f.category] = cats.get(f.category, 0) + 1
        return {
            "total": len(self.findings),
            "by_severity": counts,
            "by_category": cats,
        }

    def has_critical(self):
        return any(f.severity == "critical" for f in self.findings)

    def has_high(self):
        return any(f.severity == "high" for f in self.findings)


class AgentShieldScanner:
    def __init__(self, rules=None):
        self.rules = rules or RULES

    def _scan_line(self, line_no, content, filename):
        findings = []
        snippet = content.strip()
        if len(snippet) > 120:
            snippet = snippet[:117] + "..."
        for rule_id, rule in self.rules.items():
            if re.search(rule["pattern"], content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=rule["severity"],
                        category=rule["category"],
                        file=filename,
                        line=line_no,
                        message=rule["description"],
                        snippet=snippet,
                    )
                )
        return findings

    def scan_text(self, text, filename="<stdin>"):
        findings = []
        for i, line in enumerate(text.splitlines(), start=1):
            findings.extend(self._scan_line(i, line, filename))
        return ScanResult(findings)

    def scan_file(self, path):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return self.scan_text(fh.read(), filename=os.path.abspath(path))

    def scan_directory(self, path):
        findings = []
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                if name.endswith(SCAN_EXTENSIONS):
                    full = os.path.join(root, name)
                    findings.extend(self.scan_file(full).findings)
        return ScanResult(findings)

    def scan_diff(self, diff_text):
        findings = []
        current_file = None
        new_line = 0
        header_re = re.compile(r"^\+\+\+ b/(.+)$")
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
        skip_prefixes = (
            "diff ", "--- ", "+++ ", "index ", "old mode", "new mode",
            "similarity", "rename from", "rename to", "@@",
        )
        for raw in diff_text.splitlines():
            if not raw:
                continue
            m = header_re.match(raw)
            if m:
                current_file = m.group(1).strip()
                new_line = 0
                continue
            m = hunk_re.match(raw)
            if m:
                new_line = int(m.group(1))
                continue
            if raw.startswith(skip_prefixes):
                continue
            if raw.startswith("+"):
                if current_file and new_line > 0:
                    findings.extend(self._scan_line(new_line, raw[1:], current_file))
                new_line += 1
            elif raw.startswith("-"):
                continue
            elif raw.startswith(" ") and new_line > 0:
                new_line += 1
        return ScanResult(findings)

    def _env_context(self, rel):
        r = rel.replace(os.sep, "/").lower()
        base = os.path.basename(r)
        if base == "skill.md" or "/skills/" in r or r.startswith("skills/"):
            return "skill"
        if base in (".mcp.json", "mcp.json") or r.endswith(".mcp.json"):
            return "mcp_config"
        if base == "settings.local.json" and ".claude" in r:
            return "agent_settings"
        if base == "settings.json" and (r == "settings.json" or ".claude" in r):
            return "agent_settings"
        if r.startswith(".github/workflows/"):
            return "workflow"
        if base == ".env":
            return "env"
        return None

    def scan_environment(self, root):
        root = os.path.abspath(root)
        matches = []
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                ctx = self._env_context(rel)
                if ctx:
                    matches.append((rel, ctx, full))
        by_file = {}
        all_findings = []
        categories = set()
        for rel, ctx, full in matches:
            result = self.scan_file(full)
            cats = {f.category for f in result.findings}
            categories |= cats
            by_file[rel] = {
                "context": ctx,
                "categories_triggered": sorted(cats),
                "findings": result.to_dict(),
            }
            all_findings.extend(result.findings)
        result = ScanResult(all_findings)
        return {
            "root": root,
            "files_scanned": [m[0] for m in matches],
            "by_file": by_file,
            "categories_triggered": sorted(categories),
            "total_findings": len(all_findings),
            "has_critical": result.has_critical(),
            "has_high": result.has_high(),
        }
