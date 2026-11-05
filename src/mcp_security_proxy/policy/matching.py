"""Case-sensitive, order-independent rule selection."""

from fnmatch import fnmatchcase

from mcp_security_proxy.policy.model import PolicyConfig, Rule


def matching_rules(config: PolicyConfig, server_id: str, tool_name: str) -> tuple[Rule, ...]:
    """Return every match, ordered by ID solely to stabilize reason presentation."""
    return tuple(
        sorted(
            (
                rule
                for rule in config.rules
                if fnmatchcase(server_id, rule.server) and fnmatchcase(tool_name, rule.tool)
            ),
            key=lambda rule: rule.id,
        )
    )
