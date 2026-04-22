#!/usr/bin/env python3
"""
my-project Guardrail Enforcement System.
Prevents credential leaks, dangerous operations, and corporate crossover.

Usage:
    python3 enforcer.py check 'command to check'
    python3 enforcer.py sync                       # rules.json -> settings.json
    python3 enforcer.py report                     # violation report
"""

import re
import os
import sys
import json
import time
from datetime import datetime
from typing import Dict, List, Tuple

KLAUDIO_DIR = os.path.expanduser("~/my-project")


class GuardrailEnforcer:
    def __init__(self):
        self.config_file = os.path.join(KLAUDIO_DIR, "guardrails", "rules.json")
        self.log_file = os.path.expanduser("~/.project-cache/security/violations.jsonl")
        self.load_rules()
        self.violations = []

    def load_rules(self):
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                self.rules = json.load(f)
        else:
            print(f"FAIL CLOSED: {self.config_file} not found. Blocking all operations.", file=sys.stderr)
            self.rules = {"security": {"fail_closed": {
                "patterns": [".*"],
                "action": "block",
                "message": "BLOCKED: rules.json missing — fail closed"
            }}}

    def check_operation(self, operation: str, context: Dict = None) -> Tuple[bool, str]:
        violations = []

        for category, category_rules in self.rules.items():
            for rule_name, rule_config in category_rules.items():
                for pattern in rule_config.get("patterns", []):
                    if re.search(pattern, operation, re.IGNORECASE):
                        violations.append((rule_name, rule_config))

        for rule_name, rule_config in violations:
            action = rule_config["action"]
            message = rule_config["message"]
            self.log_violation(rule_name, operation, action)

            if action == "block":
                return False, message
            elif action == "block_on_friday":
                if datetime.now().weekday() == 4:
                    return False, message
            elif action == "require_confirmation":
                if os.environ.get("CLAUDE_HOOK_MODE") or not sys.stdin.isatty():
                    print(f"WARNING: {message}")
                else:
                    print(message)
                    response = input("Proceed? (yes/no): ")
                    if response.lower() != "yes":
                        return False, "Cancelled by user"

        return True, "OK"

    def log_violation(self, rule_name: str, operation: str, action: str):
        violation = {
            "timestamp": datetime.now().isoformat(),
            "rule": rule_name,
            "operation": operation[:200],
            "action": action
        }
        self.violations.append(violation)
        try:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(violation) + "\n")
        except OSError:
            pass

    def sync_to_settings(self, settings_path: str = None) -> Dict:
        """Merge rules.json block patterns into settings.json (additive, not overwrite).

        - Patterns from rules.json are always included.
        - Existing patterns in settings.json that aren't in rules.json are preserved.
        - Duplicates are removed (preserving order).
        """
        if settings_path is None:
            settings_path = os.path.join(KLAUDIO_DIR, ".claude", "settings.json")

        rules_patterns = []
        for category, category_rules in self.rules.items():
            for rule_name, rule_config in category_rules.items():
                if rule_config.get("action") == "block":
                    rules_patterns.extend(rule_config.get("patterns", []))

        with open(settings_path, 'r') as f:
            settings = json.load(f)

        existing_patterns = settings.get("permissions", {}).get("bash", {}).get("blockPatterns", [])

        # Merge: rules first, then any existing extras not already covered
        seen = set()
        merged = []
        for p in rules_patterns + existing_patterns:
            if p not in seen:
                seen.add(p)
                merged.append(p)

        settings.setdefault("permissions", {}).setdefault("bash", {})["blockPatterns"] = merged

        with open(settings_path, 'w') as f:
            json.dump(settings, f, indent=2)
            f.write("\n")

        new_from_rules = len([p for p in rules_patterns if p not in set(existing_patterns)])
        preserved_extras = len([p for p in existing_patterns if p not in set(rules_patterns)])

        return {
            "total": len(merged),
            "from_rules": len(set(rules_patterns)),
            "preserved_extras": preserved_extras,
            "new_added": new_from_rules,
            "settings_path": settings_path
        }

    def generate_report(self) -> str:
        if not os.path.exists(self.log_file):
            return "No violations logged"

        violations = []
        with open(self.log_file, 'r') as f:
            for line in f:
                try:
                    violations.append(json.loads(line))
                except:
                    continue

        if not violations:
            return "No violations logged"

        rule_counts = {}
        for v in violations:
            rule = v["rule"]
            rule_counts[rule] = rule_counts.get(rule, 0) + 1

        report = f"my-project Guardrail Report\n"
        report += f"Total Violations: {len(violations)}\n"
        report += f"Generated: {datetime.now():%Y-%m-%d %H:%M}\n\n"
        report += "Top Violated Rules:\n"
        for rule, count in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
            report += f"  - {rule}: {count}\n"

        recent = violations[-5:]
        report += "\nRecent:\n"
        for v in reversed(recent):
            report += f"  - {v['timestamp'][:19]} | {v['rule']} ({v['action']})\n"

        return report


def main():
    if not sys.stdin.isatty():
        os.environ["CLAUDE_HOOK_MODE"] = "1"

    enforcer = GuardrailEnforcer()

    if len(sys.argv) < 2:
        print("Usage: enforcer.py [check|report|sync] [operation]")
        sys.exit(1)

    command = sys.argv[1]

    if command == "check":
        if len(sys.argv) < 3:
            print("Usage: enforcer.py check 'operation'")
            sys.exit(1)
        allowed, message = enforcer.check_operation(sys.argv[2])
        print(message)
        sys.exit(0 if allowed else 1)

    elif command == "report":
        print(enforcer.generate_report())

    elif command == "sync":
        result = enforcer.sync_to_settings()
        print(f"Merged {result['total']} block patterns to {result['settings_path']}")
        print(f"  From rules.json: {result['from_rules']}")
        print(f"  Preserved extras: {result['preserved_extras']}")
        print(f"  New added: {result['new_added']}")

    else:
        print(f"Unknown command: {command}")


if __name__ == "__main__":
    main()
