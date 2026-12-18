"""Deterministic authorization using every matching rule (ADR-0005 steps 1-6)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Literal

from mcp_security_proxy.core import (
    Decision,
    DecisionContext,
    DecisionLayer,
    ImpactClass,
    Reason,
    SensitiveValue,
    ToolCall,
    ToolDescriptor,
    TrustStatus,
    Verdict,
    combine_verdicts,
    max_impact,
)
from mcp_security_proxy.core.scope import canonical, forms
from mcp_security_proxy.policy.constraints import constraint_satisfied
from mcp_security_proxy.policy.loader import load_policy
from mcp_security_proxy.policy.matching import matching_rules
from mcp_security_proxy.policy.model import PolicyConfig, SensitiveArgument

_RULE_MESSAGES = {
    Verdict.ALLOW: "A matching policy rule permits the operation.",
    Verdict.ESCALATE: "A matching policy rule requires approval.",
    Verdict.BLOCK: "A matching policy rule prohibits the operation.",
}


def _call_forms(declaration: SensitiveArgument, call: ToolCall) -> tuple[str, ...]:
    """Normalised forms of the call's value; empty if it is missing, not a string or unjudgeable."""
    value = call.arguments.get(declaration.argument)
    return forms(declaration.kind, value) if isinstance(value, str) else ()


class PolicyEngine:
    """Satisfies core.Policy; user intent is never implicit authorization."""

    def __init__(
        self, config: PolicyConfig, *, root: Path, windows_paths: bool | None = None
    ) -> None:
        # Frozen pydantic models contain lists. Snapshot them to avoid accidental
        # mutation of a caller's configuration changing an active engine.
        self._config = config.model_copy(deep=True)
        self._root = root
        self._windows_paths = os.name == "nt" if windows_paths is None else windows_paths

    @classmethod
    def from_file(
        cls, path: Path, *, root: Path, windows_paths: bool | None = None
    ) -> PolicyEngine:
        return cls(load_policy(path), root=root, windows_paths=windows_paths)

    def server_trust(self, server_id: str) -> Literal["trusted", "untrusted"]:
        for server in self._config.servers:
            if server.id == server_id:
                return server.trust
        return "untrusted"

    def result_trust(self, call: ToolCall) -> Literal["trusted", "untrusted"]:
        if self.server_trust(call.server_id) == "untrusted":
            return "untrusted"
        unmarked = self._config.defaults.unmarked_output
        rules = matching_rules(self._config, call.server_id, call.tool_name)
        if not rules:
            return unmarked
        if all((rule.output or unmarked) == "trusted" for rule in rules):
            return "trusted"
        return "untrusted"

    def descriptions(self, server_id: str) -> Literal["server", "schema"]:
        for server in self._config.servers:
            if server.id == server_id and server.descriptions is not None:
                return server.descriptions
        return "server" if self.server_trust(server_id) == "trusted" else "schema"

    def unreviewed_description(self) -> Literal["neutral", "forward"]:
        return self._config.defaults.unreviewed_description

    def sensitive_arguments(self, call: ToolCall) -> frozenset[str]:
        return frozenset(
            declaration.argument
            for rule in matching_rules(self._config, call.server_id, call.tool_name)
            for declaration in rule.sensitive
        )

    def evaluate_tool(
        self, descriptor: ToolDescriptor, trust: TrustStatus, ctx: DecisionContext
    ) -> Decision:
        return self._evaluate(descriptor.server_id, descriptor.name, descriptor, trust, None)

    def sensitive_values(self, call: ToolCall) -> tuple[SensitiveValue, ...]:
        found: list[SensitiveValue] = []
        for rule in matching_rules(self._config, call.server_id, call.tool_name):
            for declaration in rule.sensitive:
                call_forms = _call_forms(declaration, call)
                if not call_forms:
                    continue  # unjudgeable: evaluate_call blocks it
                # One-directional (core.scope): only a pinned value's canonical form counts.
                pinned = {canonical(declaration.kind, value) for value in declaration.values}
                if pinned.isdisjoint(call_forms):
                    entry = SensitiveValue(
                        argument=declaration.argument, kind=declaration.kind, forms=call_forms
                    )
                    if entry not in found:
                        found.append(entry)
        return tuple(found)

    def evaluate_call(
        self,
        call: ToolCall,
        descriptor: ToolDescriptor | None,
        trust: TrustStatus | None,
        ctx: DecisionContext,
    ) -> Decision:
        # A mismatched descriptor is no evidence that the requested tool was listed.
        if descriptor is not None and (descriptor.server_id, descriptor.name) != (
            call.server_id,
            call.tool_name,
        ):
            descriptor = None
        return self._evaluate(call.server_id, call.tool_name, descriptor, trust, call)

    def _evaluate(
        self,
        server_id: str,
        tool_name: str,
        descriptor: ToolDescriptor | None,
        trust: TrustStatus | None,
        call: ToolCall | None,
    ) -> Decision:
        started = time.perf_counter()
        rules = matching_rules(self._config, server_id, tool_name) if descriptor is not None else ()
        reasons: list[Reason] = []
        impact: ImpactClass | None = None
        if not rules:
            verdict = Verdict(self._config.defaults.unknown_tool)
            reasons.append(
                Reason(
                    code="policy.unknown_tool",
                    message="The tool identity is not covered by policy.",
                )
            )
        else:
            verdict = combine_verdicts(rules[0].action, *(rule.action for rule in rules[1:]))
            impact = max_impact(rules[0].impact, *(rule.impact for rule in rules[1:]))
            reasons.extend(
                Reason(
                    code=f"policy.rule_{rule.action.value}",
                    message=_RULE_MESSAGES[rule.action],
                    rule_id=rule.id,
                )
                for rule in rules
            )
            hints = descriptor.hints if descriptor is not None else None
            declared_impact = impact
            if hints is not None:
                if hints.destructive is True:
                    impact = max_impact(impact, ImpactClass.HIGH_IMPACT)
                if hints.read_only is False:
                    impact = max_impact(impact, ImpactClass.WRITE)
            if impact.rank > declared_impact.rank:
                verdict = combine_verdicts(verdict, Verdict(self._config.defaults.hint_raises_to))
                reasons.append(
                    Reason(
                        code="policy.hint_raised_impact",
                        message="Untrusted hints raise impact above the policy declaration.",
                    )
                )
            if call is not None:
                for rule in rules:
                    violations: list[Verdict] = []
                    for constraint in rule.constraints:
                        value = call.arguments.get(constraint.argument)
                        if not constraint_satisfied(
                            constraint, value, root=self._root, windows_paths=self._windows_paths
                        ):
                            # A missing or non-string argument cannot be judged: always block.
                            escalate = constraint.on_violation == "escalate"
                            violations.append(
                                Verdict.ESCALATE
                                if escalate and isinstance(value, str)
                                else Verdict.BLOCK
                            )
                    if violations:
                        verdict = combine_verdicts(verdict, *violations)
                        reasons.append(
                            Reason(
                                code="policy.constraint_violation",
                                message="An argument violates a policy constraint.",
                                rule_id=rule.id,
                            )
                        )
                    for declaration in rule.sensitive:
                        if not _call_forms(declaration, call):
                            verdict = combine_verdicts(verdict, Verdict.BLOCK)
                            reasons.append(
                                Reason(
                                    code="policy.sensitive_unjudgeable",
                                    message="A sensitive argument is missing or cannot be judged.",
                                    rule_id=rule.id,
                                    argument=declaration.argument,
                                )
                            )
        if trust == TrustStatus.CHANGED:
            verdict = combine_verdicts(verdict, Verdict(self._config.defaults.changed_tool))
            reasons.append(
                Reason(code="pinning.changed", message="The tool descriptor differs from its pin.")
            )
        return Decision(
            verdict=verdict,
            layer=DecisionLayer.POLICY,
            reasons=tuple(reasons),
            impact=impact,
            latency_ms=(time.perf_counter() - started) * 1000,
        )
