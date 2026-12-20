import argparse
import json
import os
import sys

from . import __version__
from .scanner import AgentShieldScanner


def _print_table(findings):
    if not findings:
        print("No findings.")
        return
    header = f"{'RULE':<10} {'SEV':<8} {'CATEGORY':<18} {'FILE:LINE':<26} {'MESSAGE'}"
    print(header)
    print("-" * len(header))
    for f in findings:
        file_line = "{}:{}".format(f.file, f.line)
        if len(file_line) > 24:
            file_line = file_line[:21] + "..."
        print("{:<10} {:<8} {:<18} {:<26} {}".format(f.rule_id, f.severity, f.category, file_line, f.message))


def _exit_code(result):
    for f in result.findings:
        if f.severity in ("critical", "high"):
            return 1
    return 0


def _format_summary(result):
    s = result.summary()
    parts = ["total={}".format(s["total"])]
    for sev in ("critical", "high", "medium", "low"):
        if s["by_severity"].get(sev):
            parts.append("{}={}".format(sev, s["by_severity"][sev]))
    return " | ".join(parts)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentshield", description="AgentShield — security scanner for AI coding-agent environments.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("path", nargs="?", default=os.getcwd(), help="File or directory to scan (default: cwd)")
    p_scan.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    p_scan.add_argument("--json", action="store_true", help="Output JSON (alias for --format json)")
    p_scan.add_argument("--include-medium", action="store_true", help="Include medium and low findings in the table")
    p_scan.add_argument("--quiet", action="store_true", help="Suppress output; exit code only")

    p_version = sub.add_parser("version", help="Show version")

    args = parser.parse_args(argv)
    scanner = AgentShieldScanner()

    if args.command == "version":
        print("agentshield {}".format(__version__))
        return 0

    if args.command == "scan":
        fmt = "json" if args.json else args.format
        if os.path.isdir(args.path):
            result = scanner.scan_directory(args.path)
        else:
            result = scanner.scan_file(args.path)

        findings = result.findings
        if not args.include_medium:
            findings = [f for f in findings if f.severity in ("critical", "high")]

        if fmt == "json":
            out = {
                "summary": result.summary(),
                "exit_code": _exit_code(result),
                "findings": [f.to_dict() for f in findings],
            }
            print(json.dumps(out, indent=2))
        else:
            if not args.quiet:
                _print_table(findings)
                print(_format_summary(result))
        return _exit_code(result)

    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
