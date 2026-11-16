"""Local prompt-injection guard (Phase 3, ADR-0009).

Importing this package never imports ``torch`` or ``transformers``: the model runtime is
imported lazily, only when a model is actually loaded (plan section 4.3). Entry points:

* ``REGISTRY`` and ``open_guard`` (production: validated entries only; static checks now,
  hash verification and model loading on ``LocalGuard.start()``);
* ``run_doctor``, ``download``, ``run_validation`` (the ``guard`` CLI subcommands);
* ``StubGuard`` (deterministic, model-free, for tests).
"""

from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import Profile

__all__ = [
    "PROFILES",
    "Profile",
]
