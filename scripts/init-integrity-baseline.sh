#!/bin/bash
# Generate SHA256 integrity baseline for critical my-project defense files
# Run after any authorized change to guardrails/hooks

set -euo pipefail

KLAUDIO_DIR="${HOME}/my-project"
CACHE_DIR="${HOME}/.project-cache/security"
CHECKSUM_FILE="${CACHE_DIR}/defense-checksums.sha256"

mkdir -p "$CACHE_DIR"

DEFENSE_FILES=(
    "guardrails/rules.json"
    "guardrails/enforcer.py"
    "guardrails/sanitize.py"
    "guardrails/scan_content.py"
    "guardrails/audit-logger.py"
    ".claude/hooks/pre-tool-enforcer.sh"
    ".claude/hooks/post-tool-guard.sh"
    ".claude/hooks/on-stop.sh"
    ".claude/settings.json"
    ".claude/mcp.json"
    "CLAUDE.md"
    "scripts/pre-commit-hook.sh"
    "scripts/security-audit.sh"
)

cd "$KLAUDIO_DIR"

> "$CHECKSUM_FILE"
COUNT=0

for f in "${DEFENSE_FILES[@]}"; do
    if [ -f "$f" ]; then
        shasum -a 256 "$f" >> "$CHECKSUM_FILE"
        COUNT=$((COUNT + 1))
    else
        echo "WARNING: $f not found — skipping"
    fi
done

echo "Baseline created: $CHECKSUM_FILE ($COUNT files)"
