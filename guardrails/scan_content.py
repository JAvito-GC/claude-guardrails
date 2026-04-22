#!/usr/bin/env python3
"""Scan Write/Edit tool input for real credentials.
Called from pre-tool-enforcer.sh. Reads hook JSON from stdin.
Exit 0 = clean, exit 2 = blocked (prints reason to stdout).
"""
import sys, json, re

try:
    data = json.load(sys.stdin)
except (json.JSONDecodeError, ValueError):
    sys.exit(0)

inp = data.get("tool_input", data.get("input", {}))
if isinstance(inp, str):
    try:
        inp = json.loads(inp)
    except (json.JSONDecodeError, ValueError):
        sys.exit(0)

file_path = inp.get("file_path", "")
content = str(inp.get("content", inp.get("new_string", "")))[:5000]

# Skip defense files — they legitimately contain credential regex patterns
if "/guardrails/" in file_path or "/test_guards" in file_path:
    sys.exit(0)

if not content:
    sys.exit(0)

issues = []
if re.search(r"sk-[a-zA-Z0-9]{40,}", content):
    issues.append("Anthropic API key")
if re.search(r"shpua_[a-zA-Z0-9]{30,}", content):
    issues.append("Shopify user token")
if re.search(r"shpat_[a-zA-Z0-9]{30,}", content):
    issues.append("Shopify admin token")
if re.search(r"ghp_[a-zA-Z0-9]{36}", content):
    issues.append("GitHub personal token")
if re.search(r"AKIA[A-Z0-9]{16}", content):
    issues.append("AWS access key")
if re.search(r"sk-or-v1-[a-zA-Z0-9]{40,}", content):
    issues.append("OpenRouter API key")
if re.search(r"-----BEGIN (RSA |OPENSSH )?PRIVATE KEY-----", content):
    issues.append("Private key")

if issues:
    print(", ".join(issues))
    sys.exit(2)
sys.exit(0)
