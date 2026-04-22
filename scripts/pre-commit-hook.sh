#!/usr/bin/env bash
# Pre-commit hook: block credential leaks in my-project repos
# Install: cp scripts/pre-commit-hook.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

set -euo pipefail

# Load corporate terms from creds file (if available)
[ -f "${HOME}/.project-creds.sh" ] && source "${HOME}/.project-creds.sh" 2>/dev/null || true

# --- Git identity check ---
# Commits must use personal email, never corporate
GIT_EMAIL=$(git config user.email 2>/dev/null || echo "")
CORPORATE_TERMS="${KLAUDIO_CORP_TERMS:-}"
if [ -n "$CORPORATE_TERMS" ] && echo "$GIT_EMAIL" | grep -qiE "$CORPORATE_TERMS"; then
    echo "BLOCKED: git user.email contains corporate term: $GIT_EMAIL"
    echo "Fix: git config user.email 'your-personal-email@example.com'"
    exit 1
fi
if [ -z "$GIT_EMAIL" ]; then
    echo "BLOCKED: git user.email is not set"
    echo "Fix: git config user.email 'your-personal-email@example.com'"
    exit 1
fi

PATTERNS=(
    'SHOPIFY_ACCESS_TOKEN'
    'SHOPIFY_CLIENT_SECRET'
    'sk-[a-zA-Z0-9]{20,}'
    'ghp_[a-zA-Z0-9]{36}'
    'gho_[a-zA-Z0-9]{36}'
    'PRIVATE.KEY'
    'BEGIN.RSA'
    'password\s*[:=]\s*["\x27][^"\x27]{4,}'
    'api[_-]?key\s*[:=]\s*["\x27][^"\x27]{8,}'
    'secret\s*[:=]\s*["\x27][^"\x27]{8,}'
)

STAGED=$(git diff --cached --name-only --diff-filter=ACM)
if [ -z "$STAGED" ]; then
    exit 0
fi

FOUND=0
for file in $STAGED; do
    for pattern in "${PATTERNS[@]}"; do
        if git show ":$file" 2>/dev/null | grep -iEq "$pattern"; then
            echo "BLOCKED: '$file' matches pattern '$pattern'"
            FOUND=1
        fi
    done
done

if [ $FOUND -ne 0 ]; then
    echo ""
    echo "Credential or corporate reference detected. Commit rejected."
    echo "Review flagged files and remove sensitive content."
    exit 1
fi

exit 0
