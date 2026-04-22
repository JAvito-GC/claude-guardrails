# Claude Guardrails

Security guardrails for AI coding assistants (Claude Code, etc.). Prevents credential leaks, blocks dangerous operations, detects prompt injection in MCP tool outputs, and protects defense files from tampering.

## What This Does

| Layer | File | Purpose |
|-------|------|---------|
| Pre-tool hook | `hooks/pre-tool-enforcer.sh` | Blocks creds, dangerous commands, defense file tampering |
| Post-tool hook | `hooks/post-tool-guard.sh` | Audit logging, prompt injection scanning, credential leak detection |
| Stop hook | `hooks/on-stop.sh` | Uncommitted changes reminder, violation summary |
| Rule engine | `guardrails/enforcer.py` | Configurable rule checking against `rules.json` |
| Injection scanner | `guardrails/sanitize.py` | Unicode-aware prompt injection detection for MCP outputs |
| Content scanner | `guardrails/scan_content.py` | Credential detection in Write/Edit tool inputs |
| Audit logger | `guardrails/audit-logger.py` | JSONL audit trail for sensitive operations |
| Security audit | `scripts/security-audit.sh` | 8-check security posture audit |
| Integrity baseline | `scripts/init-integrity-baseline.sh` | SHA256 checksums for defense files |
| Pre-commit hook | `scripts/pre-commit-hook.sh` | Git hook: blocks credentials in commits |
| Tests | `guardrails/test_guards.py` | 68 tests covering all detection layers |

## Threats Covered

- **Credential leaks** — API keys, tokens, private keys in code or tool outputs
- **Prompt injection** — 14 pattern categories including Unicode evasion (NFKC + zero-width stripping)
- **Dangerous commands** — `rm -rf`, fork bombs, pipe-to-shell, privilege escalation
- **Defense file tampering** — Blocks `cp/mv/ln` to hooks, guardrails, and config files
- **Code injection** — Inline Python with dangerous imports, backslash rm bypass
- **Corporate crossover** — Path-based isolation between projects
- **Supply chain** — Known malicious npm package detection in lockfiles

## Setup

1. Copy `hooks/` to `.claude/hooks/`
2. Copy `guardrails/` to your project root
3. Configure `guardrails/rules.json` with your patterns
4. Add hooks to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": ".claude/hooks/pre-tool-enforcer.sh"}]},
      {"matcher": "Write", "hooks": [{"type": "command", "command": ".claude/hooks/pre-tool-enforcer.sh"}]},
      {"matcher": "Edit", "hooks": [{"type": "command", "command": ".claude/hooks/pre-tool-enforcer.sh"}]}
    ],
    "PostToolUse": [
      {"matcher": "", "hooks": [{"type": "command", "command": ".claude/hooks/post-tool-guard.sh"}]}
    ]
  }
}
```

5. Run tests: `python3 guardrails/test_guards.py`
6. Generate integrity baseline: `bash scripts/init-integrity-baseline.sh`

## Tests

```bash
python3 guardrails/test_guards.py
# 68/68 passed — ALL TESTS PASSED
```

## License

MIT
