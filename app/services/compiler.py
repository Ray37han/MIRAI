from dataclasses import dataclass
from typing import Any

import httpx


class CompilationError(Exception):
    """Raised when a ruleset cannot be compiled into executable rules."""


@dataclass(frozen=True)
class CompiledRule:
    """Executable representation of one Night Watch rule."""

    id: str
    priority: int
    enabled: bool
    when: dict[str, Any]
    decision: str
    reason: str
    freeze: bool = False
    stop: bool = True


@dataclass(frozen=True)
class CompiledRuleset:
    """Compiled ruleset with default outcome and rules."""

    version: str
    default_decision: str
    default_reason: str
    rules: list[CompiledRule]


async def compile_ruleset(
    raw_ruleset: dict[str, Any],
    http_client: httpx.AsyncClient | None = None,
) -> CompiledRuleset:
    """Stub compiler hook: accepts pre-compiled rules or defaults English rules to no-op."""
    _ = http_client
    default_cfg = raw_ruleset["default"]
    compiled_rules: list[CompiledRule] = []
    for raw_rule in raw_ruleset.get("rules", []):
        if "when" in raw_rule and "then" in raw_rule:
            then = raw_rule["then"]
            compiled_rules.append(
                CompiledRule(
                    id=raw_rule["id"],
                    priority=raw_rule["priority"],
                    enabled=raw_rule["enabled"],
                    when=raw_rule["when"],
                    decision=then["decision"],
                    reason=then["reason"],
                    freeze=bool(then.get("freeze", False)),
                    stop=bool(raw_rule.get("stop", True)),
                )
            )
        else:
            compiled_rules.append(
                CompiledRule(
                    id=raw_rule["id"],
                    priority=raw_rule["priority"],
                    enabled=raw_rule["enabled"],
                    when={"any": []},
                    decision=default_cfg["decision"],
                    reason=default_cfg["reason"],
                    freeze=False,
                    stop=False,
                )
            )

    return CompiledRuleset(
        version=raw_ruleset["version"],
        default_decision=default_cfg["decision"],
        default_reason=default_cfg["reason"],
        rules=compiled_rules,
    )
