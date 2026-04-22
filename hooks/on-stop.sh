#!/bin/bash
# my-project Stop Hook — runs when Claude finishes a turn
# Light version: uncommitted changes reminder + guardrail violation summary

set -e

KLAUDIO_DIR="${HOME}/my-project"
cd "$KLAUDIO_DIR"

YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'

# --- Uncommitted changes reminder ---
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
        echo -e "${YELLOW}Uncommitted changes in my-project. Commit if work is complete.${NC}"
    fi
fi

# --- Guardrail violation summary (if any today) ---
TODAY=$(date -u +%Y-%m-%d)
VIOLATION_LOG="${HOME}/.project-cache/security/violations.jsonl"
if [ -f "$VIOLATION_LOG" ]; then
    TODAY_COUNT=$(grep -c "$TODAY" "$VIOLATION_LOG" 2>/dev/null || echo "0")
    if [ "$TODAY_COUNT" -gt 0 ]; then
        echo -e "${YELLOW}${TODAY_COUNT} guardrail violation(s) today. Run: python3 guardrails/enforcer.py report${NC}"
    fi
fi

exit 0
