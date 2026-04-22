"""Audit logger for my-project tool calls.

Logs Shopify API, firecrawl, youtube-transcriber, and deployment operations
to JSONL for compliance and review.

Called from PostToolUse hook or manually.

Usage:
    echo "$TOOL_INPUT" | python3 audit-logger.py log
    python3 audit-logger.py report [date]
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path.home() / ".project-cache" / "audit"
LOG_DIR.mkdir(parents=True, exist_ok=True)

_AUDIT_PATTERNS = {
    r"shopify|myshopify": "shopify_api",
    r"firecrawl|scrape|crawl": "firecrawl_scrape",
    r"youtube|transcrib": "youtube_transcribe",
    r"ssh|scp|deploy": "deployment",
    r"git\s+push": "git_push",
    r"curl.*-X\s+(POST|PUT|DELETE)": "outbound_write",
}


def classify_tool(tool_name: str, command: str = "") -> str | None:
    combined = f"{tool_name} {command}"
    for pattern, category in _AUDIT_PATTERNS.items():
        if re.search(pattern, combined, re.IGNORECASE):
            return category
    return None


def log_tool_call(tool_name: str, tool_input: dict, result_summary: str = "") -> None:
    command = ""
    if isinstance(tool_input, dict):
        command = tool_input.get("command", tool_input.get("url", ""))

    category = classify_tool(tool_name, str(command))
    if category is None:
        return

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    log_path = LOG_DIR / f"audit-{today}.jsonl"

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool_name": tool_name,
        "category": category,
        "command_preview": str(command)[:200],
        "result_summary": result_summary[:200] if result_summary else "",
    }

    try:
        with open(log_path, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
    except OSError:
        pass


def report(date_str: str | None = None) -> None:
    if date_str is None:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    log_path = LOG_DIR / f"audit-{date_str}.jsonl"
    if not log_path.exists():
        print(f"No audit log for {date_str}")
        return

    entries = []
    with open(log_path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    if not entries:
        print(f"No entries for {date_str}")
        return

    categories: dict[str, int] = {}
    for entry in entries:
        cat = entry.get("category", "unknown")
        categories[cat] = categories.get(cat, 0) + 1

    print(f"my-project Audit Summary: {date_str}")
    print(f"Total actions: {len(entries)}")
    print("---")
    for cat, count in sorted(categories.items(), key=lambda x: -x[1]):
        print(f"  {cat}: {count}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: audit-logger.py {log|report} [date]", file=sys.stderr)
        sys.exit(1)

    command = sys.argv[1]

    if command == "log":
        try:
            data = json.load(sys.stdin)
            tool_name = data.get("tool_name", data.get("name", ""))
            tool_input = data.get("tool_input", data.get("input", {}))
            result = data.get("result_summary", "")
            log_tool_call(tool_name, tool_input, result)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

    elif command == "report":
        date_arg = sys.argv[2] if len(sys.argv) > 2 else None
        report(date_arg)

    else:
        print(f"Unknown command: {command}", file=sys.stderr)
        sys.exit(1)
