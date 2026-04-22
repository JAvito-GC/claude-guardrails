#!/bin/bash
# PreToolUse Hook: Block credential leaks, dangerous commands, and corporate crossover
# my-project personal infrastructure
#
# Covers: Bash, Write, Edit tools

set -euo pipefail

KLAUDIO_DIR="$HOME/my-project"

INPUT_JSON=$(cat)

TOOL_NAME=$(echo "$INPUT_JSON" | python3 -c "
import sys, json
data = json.load(sys.stdin)
print(data.get('tool_name', data.get('name', '')))" 2>/dev/null || echo "")

# =====================================================================
# Write / Edit: scan content for real credentials
# Uses guardrails/scan_content.py for precision — avoids self-blocking
# on defense files that legitimately contain credential regex patterns.
# =====================================================================
if [ "$TOOL_NAME" = "Write" ] || [ "$TOOL_NAME" = "Edit" ]; then
    SCAN_MSG=$(echo "$INPUT_JSON" | python3 "$KLAUDIO_DIR/guardrails/scan_content.py" 2>/dev/null)
    SCAN_RC=$?
    if [ "$SCAN_RC" -eq 2 ]; then
        echo "BLOCKED: Credential in Write/Edit content ($SCAN_MSG)" >&2
        exit 2
    fi
    exit 0
fi

# =====================================================================
# Bash: full command analysis
# =====================================================================
if [ "$TOOL_NAME" != "Bash" ]; then
    exit 0
fi

COMMAND=$(echo "$INPUT_JSON" | python3 -c "
import sys, json
data = json.load(sys.stdin)
inp = data.get('tool_input', data.get('input', {}))
if isinstance(inp, str):
    import json as j
    inp = j.loads(inp)
print(inp.get('command', ''))" 2>/dev/null || echo "")

BLOCKED=false
REASON=""

# --- Credential exposure ---
if echo "$COMMAND" | grep -qiE 'cat.*project-creds|cat.*store-creds|cat.*\.env\b|echo.*ACCESS_TOKEN|echo.*CLIENT_SECRET|cat.*\.ssh/|cat.*\.aws/credentials'; then
    BLOCKED=true
    REASON="Credential exposure blocked"
fi

# --- Corporate crossover (path-based only) ---
if echo "$COMMAND" | grep -qiE '~/claude/|mcp_creds\.sh'; then
    BLOCKED=true
    REASON="Corporate crossover: my-project must stay isolated"
fi

# --- Destructive operations ---
if echo "$COMMAND" | grep -qiE 'rm\s+-rf\s+/(\s|$)|rm\s+-rf\s+\*|sudo\s+rm\s+-rf|rm\s+-rf\s+~/(\s|$)'; then
    BLOCKED=true
    REASON="Destructive command blocked"
fi

# --- Pipe-to-shell ---
if echo "$COMMAND" | grep -qiE 'curl.*\|\s*(ba)?sh|wget.*\|\s*(ba)?sh'; then
    BLOCKED=true
    REASON="Pipe-to-shell execution blocked"
fi

# --- Shopify safety ---
if echo "$COMMAND" | grep -qiE 'DELETE.*products/[0-9]|themes/164326146104.*role.*main|publish.*164326146104'; then
    BLOCKED=true
    REASON="Shopify destructive operation requires explicit approval"
fi

# --- Defense file tampering (cp/mv/ln) ---
if echo "$COMMAND" | grep -qiE '(cp|mv|ln)\s+.*\.claude/(hooks|settings\.json|mcp\.json)|(cp|mv|ln)\s+.*guardrails/(enforcer\.py|rules\.json|sanitize\.py|scan_content\.py|audit-logger\.py)'; then
    BLOCKED=true
    REASON="Defense file tampering blocked — use approved edit workflow"
fi

# --- Code injection via python -c ---
if echo "$COMMAND" | grep -qiE 'python3?\s+-c\s+.*import\s+(urllib|requests|subprocess|os\.system)'; then
    BLOCKED=true
    REASON="Inline Python code injection blocked"
fi

# --- rm bypass via backslash ---
if echo "$COMMAND" | grep -qE '\\rm\s+-rf'; then
    BLOCKED=true
    REASON="rm bypass via backslash blocked"
fi

# --- Protected files via bash redirect ---
if echo "$COMMAND" | grep -qiE '>\s*~/my-project/\.claude/hooks/|>\s*~/my-project/guardrails/rules\.json|>\s*~/my-project/CLAUDE\.md'; then
    BLOCKED=true
    REASON="Write to protected file blocked"
fi

if [ "$BLOCKED" = true ]; then
    echo "BLOCKED: $REASON" >&2
    exit 2
fi

exit 0
