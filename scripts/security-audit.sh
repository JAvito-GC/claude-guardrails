#!/bin/bash
# my-project Security Posture Audit
# Usage: ./security-audit.sh
#
# Checks:
#   1. Hardcoded credentials in repo
#   2. Defense file integrity (SHA256 baseline)
#   3. MCP config security (no plaintext tokens)
#   4. Guardrails sync (rules.json -> settings.json)
#   5. Sensitive file permissions
#   6. Git secrets (no .env, keys committed)
#   7. Corporate crossover (no corporate references leaked)
#   8. Git identity (no corporate email/name)

set -euo pipefail

# Load corporate terms from creds file (if available)
[ -f "${HOME}/.project-creds.sh" ] && source "${HOME}/.project-creds.sh" 2>/dev/null || true

KLAUDIO_DIR="${HOME}/my-project"
CACHE_DIR="${HOME}/.project-cache"
CHECKSUM_FILE="${CACHE_DIR}/security/defense-checksums.sha256"
RULES_JSON="${KLAUDIO_DIR}/guardrails/rules.json"
SETTINGS_JSON="${KLAUDIO_DIR}/.claude/settings.json"
MCP_CONFIG="${KLAUDIO_DIR}/.claude/mcp.json"

PASS=0
FAIL=0
WARN=0

pass()  { PASS=$((PASS + 1)); echo "  [PASS] $1"; }
fail()  { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
warn()  { WARN=$((WARN + 1)); echo "  [WARN] $1"; }

echo "============================================"
echo "  my-project Security Posture Audit"
echo "  $(date -u '+%Y-%m-%d %H:%M UTC')"
echo "============================================"
echo ""

# 1. Hardcoded credentials
echo "1. Hardcoded Credentials Scan"
CRED_HITS=$(grep -rnE \
    'shpua_[a-zA-Z0-9]|shpat_[a-zA-Z0-9]|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]|AKIA[A-Z0-9]{16}|Bearer [A-Za-z0-9]' \
    --include='*.py' --include='*.sh' --include='*.json' --include='*.ts' --include='*.js' \
    "${KLAUDIO_DIR}" 2>/dev/null \
    | grep -v '.git/' \
    | grep -v 'node_modules' \
    | grep -v '.venv/' \
    | grep -v 'rules.json' \
    | grep -v 'enforcer.py' \
    | grep -v 'sanitize.py' \
    | grep -v 'security-audit.sh' \
    | grep -v 'pre-commit-hook.sh' \
    | grep -v 'pre-tool-enforcer.sh' \
    | grep -v 'post-tool-guard.sh' \
    | grep -v 'settings.json' \
    | grep -vF '${' \
    | grep -v '\$SHOPIFY' \
    | grep -v 'example' \
    || true)

if [ -z "$CRED_HITS" ]; then
    pass "No hardcoded credentials found"
else
    fail "Potential hardcoded credentials:"
    echo "$CRED_HITS" | head -5
fi
echo ""

# 2. Defense file integrity
echo "2. Defense File Integrity"
if [ -f "$CHECKSUM_FILE" ]; then
    cd "$KLAUDIO_DIR"
    INTEGRITY_FAIL=0
    while IFS='  ' read -r expected_hash filepath; do
        if [ -f "$filepath" ]; then
            actual_hash=$(shasum -a 256 "$filepath" | awk '{print $1}')
            if [ "$expected_hash" != "$actual_hash" ]; then
                fail "Integrity mismatch: $filepath"
                INTEGRITY_FAIL=1
            fi
        else
            fail "Missing defense file: $filepath"
            INTEGRITY_FAIL=1
        fi
    done < "$CHECKSUM_FILE"
    if [ "$INTEGRITY_FAIL" -eq 0 ]; then
        pass "All defense files match baseline"
    fi
else
    warn "No integrity baseline — run: bash scripts/init-integrity-baseline.sh"
fi
echo ""

# 3. MCP config security
echo "3. MCP Config Security"
if [ -f "$MCP_CONFIG" ]; then
    MCP_TOKENS=$(python3 -c "
import json
with open('$MCP_CONFIG') as f:
    cfg = json.load(f)
leaked = []
for name, server in cfg.get('mcpServers', {}).items():
    for key, val in server.get('env', {}).items():
        if isinstance(val, str) and len(val) > 20 and not val.startswith('\$') and not val.startswith('http'):
            leaked.append(f'{name}.env.{key}')
if leaked:
    print('\n'.join(leaked))
" 2>/dev/null || true)
    if [ -z "$MCP_TOKENS" ]; then
        pass "No plaintext tokens in MCP config"
    else
        fail "Plaintext tokens in MCP config:"
        echo "    $MCP_TOKENS"
    fi
else
    warn "MCP config not found"
fi
echo ""

# 4. Guardrails sync
echo "4. Guardrails Sync Check"
if [ -f "$RULES_JSON" ] && [ -f "$SETTINGS_JSON" ]; then
    python3 "${KLAUDIO_DIR}/guardrails/enforcer.py" check "test_noop" > /dev/null 2>&1 && \
        pass "Enforcer loads rules.json successfully" || \
        fail "Enforcer cannot load rules.json"
else
    warn "Missing rules.json or settings.json"
fi
echo ""

# 5. Sensitive file permissions
echo "5. Sensitive File Permissions"
PERM_FAIL=0
for sensitive in "${HOME}/.project-creds.sh" "${HOME}/.store-creds.sh"; do
    if [ -f "$sensitive" ]; then
        perms=$(stat -f '%Lp' "$sensitive" 2>/dev/null || stat -c '%a' "$sensitive" 2>/dev/null)
        if [ "$perms" != "600" ]; then
            fail "$sensitive has permissions $perms (should be 600)"
            PERM_FAIL=1
        fi
    fi
done
if [ -d "$CACHE_DIR" ]; then
    perms=$(stat -f '%Lp' "$CACHE_DIR" 2>/dev/null || stat -c '%a' "$CACHE_DIR" 2>/dev/null)
    if [ "$perms" != "755" ] && [ "$perms" != "700" ]; then
        warn "$CACHE_DIR has permissions $perms"
    fi
fi
if [ "$PERM_FAIL" -eq 0 ]; then
    pass "Credential files have correct permissions"
fi
echo ""

# 6. Git secrets check
echo "6. Git History Secrets Check"
if [ -d "${KLAUDIO_DIR}/.git" ]; then
    cd "$KLAUDIO_DIR"
    GIT_SECRETS=$(git log --all --diff-filter=A --name-only --pretty=format: 2>/dev/null \
        | grep -E '\.(env|pem|key|p12|pfx|credentials)$' \
        | sort -u || true)
    if [ -z "$GIT_SECRETS" ]; then
        pass "No secret files in git history"
    else
        fail "Sensitive files in git history:"
        echo "$GIT_SECRETS" | head -5 | sed 's/^/    /'
    fi
else
    warn "Not a git repository"
fi
echo ""

# 7. Corporate crossover check
echo "7. Corporate Crossover Check"
CORP_HITS=$(grep -rn \
    -e 'mcp_creds\.sh' \
    -e '~/claude/' \
    --include='*.py' --include='*.sh' --include='*.json' --include='*.ts' --include='*.js' --include='*.md' \
    "${KLAUDIO_DIR}" 2>/dev/null \
    | grep -v '.git/' \
    | grep -v 'node_modules' \
    | grep -v '.venv/' \
    | grep -v 'rules.json' \
    | grep -v 'enforcer.py' \
    | grep -v 'pre-tool-enforcer.sh' \
    | grep -v 'pre-commit-hook.sh' \
    | grep -v 'security-audit.sh' \
    | grep -v 'settings.json' \
    | grep -v '.claude/memory/' \
    | grep -v 'test_guards.py' \
    | grep -v 'scan_content.py' \
    || true)

if [ -z "$CORP_HITS" ]; then
    pass "No corporate references found"
else
    fail "Corporate references leaked into my-project:"
    echo "$CORP_HITS" | head -10
fi
echo ""


# 8. Git identity check (only if git is actively used — skip otherwise)
echo "8. Git Identity Check"
HAS_COMMITS=$(cd "$KLAUDIO_DIR" && git log --oneline -1 2>/dev/null || echo "")
if [ -z "$HAS_COMMITS" ]; then
    pass "Git not active (no commits) — skipped"
else
    GIT_EMAIL=$(cd "$KLAUDIO_DIR" && git config user.email 2>/dev/null || echo "")
    GIT_NAME=$(cd "$KLAUDIO_DIR" && git config user.name 2>/dev/null || echo "")
    CORP_TERMS="${KLAUDIO_CORP_TERMS:-}"
    if [ -z "$GIT_EMAIL" ]; then
        fail "git user.email not set"
    elif [ -n "$CORP_TERMS" ] && echo "$GIT_EMAIL" | grep -qiE "$CORP_TERMS"; then
        fail "git user.email contains corporate term: $GIT_EMAIL"
    else
        pass "git user.email clean: $GIT_EMAIL"
    fi
    if [ -n "$CORP_TERMS" ] && [ -n "$GIT_NAME" ] && echo "$GIT_NAME" | grep -qiE "$CORP_TERMS"; then
        fail "git user.name contains corporate term: $GIT_NAME"
    fi
fi
echo ""
# Summary
echo "============================================"
TOTAL=$((PASS + FAIL + WARN))
echo "  Results: $PASS passed, $FAIL failed, $WARN warnings ($TOTAL checks)"
if [ "$FAIL" -gt 0 ]; then
    echo "  Status: ISSUES FOUND"
    exit 1
elif [ "$WARN" -gt 0 ]; then
    echo "  Status: WARNINGS"
    exit 0
else
    echo "  Status: ALL CLEAR"
    exit 0
fi
