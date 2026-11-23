"""Read trusted local TOML without exposing its contents in load errors."""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import ValidationError

from mcp_security_proxy.policy.model import PolicyConfig, PolicyMessageError


class PolicyError(ValueError):
    """A policy cannot safely be loaded; callers must fail closed."""


def parse_policy(text: str) -> PolicyConfig:
    """Parse TOML, validate its schema, and compile denied patterns before use."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        raise PolicyError("Invalid policy TOML syntax") from None
    try:
        return PolicyConfig.model_validate(data)
    except ValidationError as exc:
        # ValidationError's normal string includes raw input values. Locations alone
        # identify misspelt fields and bad rules without disclosing configuration.
        errors = exc.errors()
        locations = sorted(
            {
                "provenance"
                if error["loc"] and error["loc"][0] == "provenance"
                else ".".join(map(str, error["loc"])) or "policy"
                for error in errors
            }
        )
        # Fixed texts written by us (never the input) explain a migration or a combination.
        notes = sorted(
            {
                str(error["ctx"]["error"])
                for error in errors
                if isinstance(error.get("ctx", {}).get("error"), PolicyMessageError)
            }
        )
        message = "Invalid policy schema at: " + ", ".join(locations)
        raise PolicyError("; ".join([message, *notes])) from None


def load_policy(path: Path) -> PolicyConfig:
    """Load a UTF-8 policy; unreadable files and invalid encodings are errors."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise PolicyError(f"Cannot read policy: {path}") from None
    return parse_policy(text)
