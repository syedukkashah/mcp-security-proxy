"""The run file: one experiment, its protocol hash and any BYOK spending permission.

The experiment itself is :class:`eval.model.ExperimentConfig`, validated as it is: a missing
``agent_access`` is a configuration error (ADR-0019 §4). The run file adds only what the runner
needs around it. Validation errors name the field and the expectation, never the value, so a
value pasted into the wrong field is not echoed.

A BYOK run needs a separate spending permission before any billable call (plan 4.4); it is
the ``byok_authorization`` object, valid for one experiment only.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from eval.model import ExperimentConfig, Identifier, Sha256

__all__ = ["ByokRunAuthorization", "ConfigError", "RunSpec", "load_run_spec", "spec_hash"]


class ConfigError(Exception):
    """The run file is missing, unreadable or invalid; the message never quotes a value."""


class ByokRunAuthorization(BaseModel):
    """The owner's explicit permission for billable calls in one experiment (plan 4.4)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    experiment_id: Identifier
    spending_permission: Literal["granted"]
    granted_on: date
    # Plan 4.4: provider cap mechanisms are verified, not assumed.
    provider_cap_verified: Literal[True]


class RunSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    experiment_id: Identifier
    protocol_hash: Sha256
    experiment: ExperimentConfig
    byok_authorization: ByokRunAuthorization | None = None  # None: no billable call allowed

    @model_validator(mode="after")
    def _authorization_matches(self) -> RunSpec:
        authorization = self.byok_authorization
        if authorization is None:
            return self
        if self.experiment.agent_access != "byok":
            raise ValueError("a BYOK authorization belongs to a byok experiment only")
        if authorization.experiment_id != self.experiment_id:
            raise ValueError("the BYOK authorization names another experiment")
        return self


def load_run_spec(path: Path) -> RunSpec:
    """Read and validate a JSON run file.

    JSON, not TOML: arm fields such as ``policy_path`` are required and may be ``null``
    (``eval.model.ArmConfig``), which TOML cannot express.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise ConfigError("cannot read the run file") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ConfigError("the run file is not valid JSON") from None
    try:
        return RunSpec.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            # Pydantic messages describe the expectation, not the input (include_input=False).
            f"{'.'.join(str(part) for part in error['loc']) or '<root>'}: {error['msg']}"
            for error in exc.errors(include_input=False, include_url=False)
        )
        raise ConfigError(f"invalid run file: {problems}") from None


def spec_hash(spec: RunSpec) -> str:
    """A stable hash of the whole run file's content, recorded in the manifest."""
    return hashlib.sha256(spec.model_dump_json().encode("utf-8")).hexdigest()
