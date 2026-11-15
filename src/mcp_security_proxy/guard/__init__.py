"""Local prompt-injection guard (Phase 3, ADR-0009).

Importing this package never imports ``torch`` or ``transformers``: the model runtime is
imported lazily, only when a model is actually loaded (plan section 4.3).
"""
