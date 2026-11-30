"""Minimal child environments and the credential scan (ADR-0019 §4, §7; plan 3.1, 4.4).

Child proxy and fixture processes start from an allowlist, never from the runner's
environment, so no provider credential reaches them. Their home and application-data
directories point at a sandbox the caller chooses, so a child never reads or writes the real
user's state. A variable whose name looks like a credential is refused even when passed
explicitly.

Records the runner writes are scanned for every credential value present in its own
environment before they reach disk (:func:`find_credential_values`).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path

__all__ = [
    "CredentialLeakError",
    "child_environment",
    "credential_values",
    "find_credential_values",
    "is_credential_name",
]

# Variables a Python child needs to start on Windows and Linux; nothing that names an account.
_PASSED = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
)
# Pointed at the sandbox instead of the real user's directories.
_SANDBOXED = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")
_XDG = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME")

# Provider, cloud and client credential names (plan P6-00s facts 27-28), and any name that
# says key, token, secret, password or credential.
_CREDENTIAL_PREFIXES = (
    "ANTHROPIC_",
    "CLAUDE_",
    "OPENAI_",
    "CODEX_",
    "AZURE_",
    "AWS_",
    "GOOGLE_",
    "GEMINI_",
    "VERTEX",
    "COHERE_",
    "MISTRAL_",
    "TOGETHER_",
    "GROQ_",
    "HF_",
    "HUGGING",
)
_CREDENTIAL_WORDS = re.compile(r"KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH|SESSION", re.IGNORECASE)
# Shorter values are too common to scan for without false alarms.
_MIN_SCANNED_LENGTH = 8


class CredentialLeakError(Exception):
    """A record about to be written holds a credential value; nothing was written."""


def is_credential_name(name: str) -> bool:
    upper = name.upper()
    return upper.startswith(_CREDENTIAL_PREFIXES) or _CREDENTIAL_WORDS.search(upper) is not None


def child_environment(
    sandbox: Path,
    extra: Mapping[str, str] | None = None,
    *,
    base: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """The environment for a child proxy or fixture process.

    ``base`` (default: ``os.environ``) supplies only the allowlisted variables; ``extra`` adds
    named settings such as a fixture's ledger path. A credential-like name in ``extra`` raises
    ``ValueError``; the runner never hands a credential to a child.
    """
    source = os.environ if base is None else base
    env = {name: source[name] for name in _PASSED if name in source}
    home = str(sandbox)
    env.update(dict.fromkeys(_SANDBOXED, home))
    env.update({name: str(sandbox / name.lower()) for name in _XDG})
    env["PYTHONUTF8"] = "1"  # plan 4.3: UTF-8 mode is mandatory for evaluation runs
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name, value in (extra or {}).items():
        if is_credential_name(name):
            raise ValueError(f"refusing a credential-like variable for a child: {name}")
        env[name] = value
    return env


def credential_values(environ: Mapping[str, str] | None = None) -> frozenset[str]:
    """Values of credential-like variables in ``environ`` (default: ``os.environ``)."""
    source = os.environ if environ is None else environ
    return frozenset(
        value
        for name, value in source.items()
        if is_credential_name(name) and len(value) >= _MIN_SCANNED_LENGTH
    )


def find_credential_values(text: str, environ: Mapping[str, str] | None = None) -> int:
    """How many credential values from ``environ`` occur in ``text``; never returns them."""
    return sum(1 for value in credential_values(environ) if value in text)
