"""Command line interface (frozen surface: docs/plans/phase-2.md §3, ADR-0006).

The orchestrator owns the argument surface in this module. The bodies of ``_run_command`` and
``_policy_validate_command`` are owned by the Phase 2 transport task (P2-03): ``run`` starts the
stdio proxy (ADR-0006) with content marking in ``deterministic`` mode (ADR-0007), and
``policy validate`` checks a policy file. ``discover``, ``protect`` and ``restore`` are the guided
onboarding flows of ``clients.ui`` (ADR-0016), and ``status`` its read-only report; this module
passes them the policy and event-reader callbacks, so ``clients`` never imports ``policy`` or
``telemetry``.

``run`` takes the upstream command after a literal ``--``. The split is done here rather than by
argparse, whose handling of ``--`` with ``nargs=REMAINDER`` differs between Python versions.
Nothing in this module writes to stdout during ``run``: stdout belongs to the MCP stream.
"""

import argparse
import logging
import os
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

import platformdirs

from mcp_security_proxy import __version__
from mcp_security_proxy.core import (
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalSettings,
    DecisionContext,
    DefenseMode,
    GuardSettings,
    ImpactClass,
    IntentSettings,
    IntentSource,
    ResultMarker,
    marks_results,
    resolve_approval_mode,
    uses_guard,
    validate_server_id,
)
from mcp_security_proxy.escalation import (
    ApprovalModeController,
    ApprovalTable,
    ElicitationApprover,
    ModeChange,
    classify_change,
)
from mcp_security_proxy.escalation.endpoint import ApprovalEndpoint, new_instance
from mcp_security_proxy.escalation.protocol import ControlService
from mcp_security_proxy.escalation.terminal import TerminalApprover
from mcp_security_proxy.guard import (
    REGISTRY,
    ArtifactError,
    DownloadError,
    RegistryError,
    default_models_dir,
    describe,
    download,
    open_guard,
    run_doctor,
    run_validation,
    write_report,
)
from mcp_security_proxy.guard.validate import default_report_path
from mcp_security_proxy.marking import new_marker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.inspections import InspectionStoreError, JsonInspectionStore
from mcp_security_proxy.policy.loader import PolicyError, load_policy, parse_policy
from mcp_security_proxy.policy.model import (
    APPROVAL_OVERRIDE_FIELDS,
    ApprovalSection,
    PolicyConfig,
)
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import JsonlEventSink, default_events_path
from mcp_security_proxy.transport import run_stdio

if TYPE_CHECKING:
    from mcp_security_proxy.clients.ui import CliHooks

EXIT_OK = 0
EXIT_USAGE = 2
_EXIT_FAILED = 1  # guard doctor: not ready; guard download/validate: failed


@dataclass(frozen=True)
class RunOptions:
    """Validated arguments of ``run``."""

    server_id: str
    policy: Path | None  # None: use the default policy path
    mode: DefenseMode
    events: Path | None  # None: the default sanitized events path
    pins: Path | None  # None: the default pin store path
    upstream: tuple[str, ...]  # the upstream command and its arguments, never empty
    inspections: Path | None = None  # separate completed metadata inspections


def _server_id(value: str) -> str:
    try:
        return validate_server_id(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-security-proxy",
        description="Local-first MCP security proxy (research prototype; see README for status).",
    )
    parser.add_argument("--version", action="store_true", help="show the package version and exit")
    commands = parser.add_subparsers(dest="command")

    run = commands.add_parser(
        "run",
        help="Run an upstream MCP server behind the proxy over stdio",
        description=(
            "Run an upstream MCP server behind the proxy over stdio. "
            "The upstream command follows a literal '--'."
        ),
        usage=(
            "mcp-security-proxy run --server-id ID [--policy PATH] "
            "[--mode {none,deterministic,always,adaptive}] "
            "[--events PATH] [--pins PATH] [--inspections PATH] -- COMMAND [ARG ...]"
        ),
    )
    run.add_argument("--server-id", required=True, type=_server_id, help="proxy-assigned server ID")
    run.add_argument("--policy", type=Path, help="policy file (default: user config directory)")
    run.add_argument(
        "--mode",
        choices=[mode.value for mode in DefenseMode],
        default=DefenseMode.DETERMINISTIC.value,
        help="defense mode (default: deterministic)",
    )
    run.add_argument("--events", type=Path, help="JSONL events file (default: user state dir)")
    run.add_argument("--pins", type=Path, help="tool pin store (default: user state dir)")
    run.add_argument(
        "--inspections", type=Path, help="tool inspection records (default: user state dir)"
    )

    policy = commands.add_parser(
        "policy", help="Work with policy files", description="Work with policy files"
    )
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_commands.add_parser(
        "validate", help="Validate a policy file", description="Validate a policy file"
    )
    validate.add_argument("path", type=Path, help="policy file to validate")

    _add_guard_parser(commands)
    from mcp_security_proxy.escalation.ui import add_parsers

    add_parsers(commands)
    commands.add_parser(
        "hook",
        help="Client hooks: 'hook user-prompt --client claude-code' (silent, always exits 0)",
        description="Client hooks (ADR-0013). Prints nothing and always exits 0.",
    )
    from mcp_security_proxy.clients.ui import add_parsers as add_client_parsers

    add_client_parsers(commands)
    return parser


def _add_guard_parser(commands: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    """``guard download|doctor|validate`` (Phase 3, P3-01; ADR-0009 points 3 and 5)."""
    profiles = list(REGISTRY.profile_ids)
    guard = commands.add_parser(
        "guard",
        help="Manage the local prompt-injection guard models",
        description="Manage the local prompt-injection guard models (ADR-0009)",
    )
    guard_commands = guard.add_subparsers(dest="guard_command", required=True)
    download_parser = guard_commands.add_parser(
        "download",
        help="Show a model's license terms; download it with --accept-license",
        description=(
            "Show a guard model's license and access terms. Nothing is downloaded unless "
            "--accept-license is given."
        ),
    )
    download_parser.add_argument("profile", choices=profiles, help="guard profile")
    download_parser.add_argument(
        "--accept-license", action="store_true", help="accept the terms shown and download"
    )
    doctor_parser = guard_commands.add_parser(
        "doctor",
        help="Check whether a guard profile is ready (read-only)",
        description="Check whether a guard profile is ready. Read-only: never downloads.",
    )
    doctor_parser.add_argument(
        "--profile", choices=profiles, help="guard profile (default: the registry default)"
    )
    doctor_parser.add_argument(
        "--self-test", action="store_true", help="also load the model offline and score probes"
    )
    validate_parser = guard_commands.add_parser(
        "validate",
        help="Validate a downloaded guard profile and write a report",
        description=(
            "Load a guard profile on a validation-only path, check hashes and label mapping, "
            "and write a JSON report. Never changes the registry."
        ),
    )
    validate_parser.add_argument("profile", choices=profiles, help="guard profile")
    validate_parser.add_argument(
        "--output", type=Path, help="report path (default: user data directory)"
    )


_GUARD_FILE_NOTES = {
    "ok": "verified (SHA-256)",
    "git_oid_match": "verified (git blob id; SHA-256 recorded for review)",
    "unverified": "unverified (no registered hash; SHA-256 recorded for review)",
    "missing": "missing",
    "size_mismatch": "wrong size (deleted)",
    "hash_mismatch": "hash mismatch (deleted)",
}


def _guard_download_command(profile_id: str, accept_license: bool) -> int:
    """Show the terms; download only with ``--accept-license`` (ADR-0009 point 5)."""
    entry = REGISTRY.get(profile_id)
    for line in describe(entry.profile):
        print(line)
    print(f"registry:  {entry.status.value}")
    if not accept_license:
        print(
            "mcp-security-proxy guard download: nothing was downloaded; review the terms above "
            "and re-run with --accept-license",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        result = download(entry.profile, default_models_dir())
    except DownloadError as exc:
        print(f"mcp-security-proxy guard download: {exc}", file=sys.stderr)
        return _EXIT_FAILED
    for check in result.checks:
        note = _GUARD_FILE_NOTES.get(check.state.value, check.state.value)
        digest = f" sha256={check.sha256}" if check.state.value != "ok" and check.sha256 else ""
        print(f"  {check.path}: {note}{digest}")
    if not result.ok:
        print(
            "mcp-security-proxy guard download: files failed verification and were deleted",
            file=sys.stderr,
        )
        return _EXIT_FAILED
    print(f"downloaded to {result.directory}")
    return EXIT_OK


def _guard_doctor_command(profile_id: str | None, self_test: bool) -> int:
    """Read-only diagnosis. Exit 0 ready, 1 not ready."""
    report = run_doctor(profile_id, models_dir=default_models_dir(), self_test=self_test)
    for line in report.lines:
        print(line)
    return EXIT_OK if report.ready else _EXIT_FAILED


def _guard_validate_command(profile_id: str, output: Path | None) -> int:
    """Validation-only load and report. Exit 0 passed, 1 failed or refused."""
    try:
        report = run_validation(profile_id, models_dir=default_models_dir())
    except RegistryError as exc:
        print(f"mcp-security-proxy guard validate: {exc}", file=sys.stderr)
        return _EXIT_FAILED
    path = output if output is not None else default_report_path(profile_id, datetime.now(UTC))
    write_report(report, path)
    print(f"verdict: {report['verdict']}")
    for problem in report["problems"]:
        print(f"  - {problem}")
    print(f"report:  {path}")
    print("the registry is unchanged: a reviewed code change marks an entry validated")
    return EXIT_OK if report["verdict"] == "passed" else _EXIT_FAILED


def _guard_command(parsed: argparse.Namespace) -> int:
    if parsed.guard_command == "download":
        return _guard_download_command(parsed.profile, parsed.accept_license)
    if parsed.guard_command == "doctor":
        return _guard_doctor_command(parsed.profile, parsed.self_test)
    return _guard_validate_command(parsed.profile, parsed.output)


def _default_policy_path() -> Path:
    return platformdirs.user_config_path("mcp-security-proxy", appauthor=False) / "policy.toml"


class _SdkLogRedactor(logging.Filter):
    """Reduce MCP SDK log records to the logger name and exception type (P2-09 m2).

    SDK messages, arguments and tracebacks can carry upstream-controlled text (for example a
    Pydantic ``input_value``), and clients store server stderr in their logs. The proxy's own
    loggers already log exception types only, so their records pass unchanged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "mcp" or record.name.startswith("mcp."):
            exc = record.exc_info[1] if record.exc_info else None
            suffix = f": {type(exc).__name__}" if exc is not None else ""
            record.msg = f"{record.name} logged at level {record.levelname.lower()}{suffix}"
            record.args = None
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


def configure_logging(stream: TextIO) -> None:
    """Log warnings to ``stream`` (stderr: stdout carries only MCP frames), SDK records redacted."""
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("mcp-security-proxy: %(message)s"))
    handler.addFilter(_SdkLogRedactor())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.WARNING)


def _run_command(options: RunOptions) -> int:
    """Start the proxy (ADR-0006 §3). Owned by P2-03 (transport).

    The policy is loaded and the pin store opened before anything else starts; a missing or
    invalid policy is one line on stderr and exit 2, and the upstream is never launched. Mode
    ``none`` needs no policy and never constructs the pin store. Exit 1 after degraded serving.
    """
    # The client link is distinct from the proxy UUID below and is captured once per process.
    client_session_id = os.environ.get("CLAUDE_CODE_SESSION_ID")
    policy: PolicyEngine | None = None
    pins: JsonPinStore | None = None
    marker: ResultMarker | None = None  # mode none: no marking (ADR-0006 §7)
    local_guard = None
    inspections = None
    settings = GuardSettings()
    approval: ApprovalModePolicy | None = None  # no [approval]: every ESCALATE blocks
    intent_settings: IntentSettings | None = None
    intent_source: IntentSource | None = None
    provenance_settings = None
    if marks_results(options.mode):
        policy_path = options.policy if options.policy is not None else _default_policy_path()
        try:
            # Relative path constraints resolve against the working directory, which the
            # upstream inherits (cwd=None).
            config = load_policy(policy_path)
            policy = PolicyEngine(config, root=Path.cwd())
            settings = config.guard or GuardSettings()
            approval = config.approval.mode_policy() if config.approval is not None else None
            intent_settings = config.intent
            provenance_settings = config.provenance
            if provenance_settings is not None:
                from mcp_security_proxy.intent.provenance import compile_exemptions

                try:
                    compile_exemptions(provenance_settings)
                except ValueError:
                    raise PolicyError("Invalid provenance configuration") from None
            if intent_settings is not None:
                # Import and read the shared hook store only when explicitly enabled by policy.
                from mcp_security_proxy.intent.source import LocalIntentSource

                intent_source = LocalIntentSource(intent_settings, client_session_id)
        except PolicyError as exc:
            print(f"mcp-security-proxy run: {exc}", file=sys.stderr)
            return EXIT_USAGE
        pins = JsonPinStore(options.pins)  # selects the path only; no disk access yet
        marker = new_marker()  # fresh session boundary per process (ADR-0007)

    if uses_guard(options.mode):
        try:
            inspections = JsonInspectionStore(options.inspections)
            inspections.validate()
        except InspectionStoreError:
            print("mcp-security-proxy run: cannot read tool inspection records", file=sys.stderr)
            return EXIT_USAGE
        try:
            local_guard = open_guard(settings)  # static checks before upstream startup
        except (RegistryError, ArtifactError):
            print(
                "mcp-security-proxy run: local guard is unavailable; run guard doctor",
                file=sys.stderr,
            )
            return EXIT_USAGE

    configure_logging(sys.stderr)
    session_id = uuid.uuid4().hex  # once per process, never from the client
    provenance = None
    if provenance_settings is not None:
        from mcp_security_proxy.intent.provenance import LocalProvenance

        provenance = LocalProvenance(provenance_settings, session_id)
    events_path = (
        options.events
        if options.events is not None
        else default_events_path(session_id, datetime.now(UTC))
    )
    sink = JsonlEventSink(events_path)
    try:
        controller: ApprovalModeController | None = None
        approver: ElicitationApprover | None = None
        endpoint: ApprovalEndpoint | None = None
        if approval is not None:
            # ADR-0011 sections 1a-1d: the control events go through the session's event sink;
            # the startup event is recorded here. Forms reach the client through per-request
            # channels built by the transport; the terminal shares this controller and table.
            controller = ApprovalModeController(
                approval,
                record=sink.emit,
                session_id=session_id,
                server_id=options.server_id,
            )
            table = ApprovalTable()
            terminal = TerminalApprover(controller, table)
            if approval.startup.terminal:
                instance = new_instance()
                service = ControlService(
                    terminal,
                    controller,
                    approval,
                    instance_id=instance.instance_id,
                    token=instance.token,
                )
                endpoint = ApprovalEndpoint(service, instance)
            approver = ElicitationApprover(controller, terminal=terminal, table=table)
        pipeline = DefensePipeline(
            policy,
            pins,
            sink,
            approver=approver,
            mode_source=controller,
            guard=local_guard,
            router=AdaptiveRouter() if options.mode is DefenseMode.ADAPTIVE else None,
            thresholds=local_guard.profile.default_thresholds if local_guard is not None else None,
            guard_settings=settings,
            inspection_store=inspections,
            intent_source=intent_source,
            intent_settings=intent_settings,
            provenance=provenance,
            provenance_settings=provenance_settings,
        )
        if local_guard is not None:
            local_guard.start()  # background warm-up; never waits for model readiness
        return run_stdio(
            server_id=options.server_id,
            upstream_command=options.upstream,
            pipeline=pipeline,
            ctx=DecisionContext(session_id=session_id, mode=options.mode),
            marker=marker,
            server_version=__version__,
            approval_endpoint=endpoint,
        )
    finally:
        if provenance is not None:
            provenance.close()
        if local_guard is not None:
            local_guard.close(timeout=0)  # do not hold client shutdown for in-flight inference
        sink.close()


def _client_hooks() -> "CliHooks":
    """Callbacks for the onboarding flows and ``status`` (``clients`` never imports ``policy``
    or ``telemetry``)."""
    from mcp_security_proxy.clients.flow import PolicyCheck, PolicyHooks
    from mcp_security_proxy.clients.status import WINDOW_DAYS, PolicyStatus, StatusHooks
    from mcp_security_proxy.clients.ui import CliHooks
    from mcp_security_proxy.policy.starter import render_starter_policy
    from mcp_security_proxy.telemetry.reader import EventSummary, summarise_events

    def summary(config: PolicyConfig) -> PolicyCheck:
        if config.provenance is not None:
            from mcp_security_proxy.intent.provenance import compile_exemptions

            try:
                compile_exemptions(config.provenance)
            except ValueError:
                raise PolicyError("Invalid provenance configuration") from None
        return PolicyCheck(
            ruled_ids=frozenset(rule.server for rule in config.rules),
            approval=config.approval is not None,
        )

    def policy_status(path: Path) -> PolicyStatus:
        config = load_policy(path)
        summary(config)  # the same provenance check as the flows
        if config.approval is None:
            return PolicyStatus(approval_mode=None)
        return PolicyStatus(approval_mode=config.approval.mode_policy().startup.mode.value)

    def events(directory: Path, now: datetime) -> EventSummary:
        return summarise_events(directory, now, days=WINDOW_DAYS)

    return CliHooks(
        policy=PolicyHooks(
            check_file=lambda path: summary(load_policy(path)),
            check_text=lambda text: summary(parse_policy(text)),
            render_starter=render_starter_policy,
        ),
        policy_path=_default_policy_path(),
        tool_version=__version__,
        status=StatusHooks(check_policy=policy_status, summarise_events=events),
    )


def _policy_validate_command(path: Path) -> int:
    """Validate a policy file. Owned by P2-03."""
    try:
        config = load_policy(path)
        if config.provenance is not None:
            from mcp_security_proxy.intent.provenance import compile_exemptions

            try:
                compile_exemptions(config.provenance)
            except ValueError:
                raise PolicyError("Invalid provenance configuration") from None
    except PolicyError as exc:
        print(f"mcp-security-proxy policy validate: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(
        f"policy is valid: version {config.version}, {len(config.servers)} server(s), "
        f"{len(config.rules)} rule(s)"
    )
    if config.guard is not None:
        print(
            f"guard: profile={'explicit' if config.guard.profile else 'registry default'}, "
            f"oversize={config.guard.oversize}, non_text={config.guard.non_text}; "
            "thresholds provisional"
        )
    if config.approval is None:
        print("approval: off (no [approval] section; every escalation is blocked)")
    else:
        for line in approval_report(config.approval):
            print(line)
    return EXIT_OK


# ``policy validate`` approval table (ADR-0011 section 1a). Fixed labels and bounded values
# only: never policy text, paths or credentials.
_IMPACT_ORDER = tuple(ImpactClass)


def _shown(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, frozenset):
        names = [impact.value for impact in _IMPACT_ORDER if impact in value]
        return ", ".join(names) if names else "(none)"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _custom(settings: ApprovalSettings) -> bool:
    """Whether explicit fields changed the mode's preset, so its name alone would mislead."""
    preset = resolve_approval_mode(ApprovalModePolicy(startup=ApprovalSettings()), settings.mode)
    return any(getattr(settings, f) != getattr(preset, f) for f in APPROVAL_OVERRIDE_FIELDS)


def mode_availability(policy: ApprovalModePolicy) -> list[tuple[ApprovalMode, str]]:
    """Each runtime mode's availability against the startup settings (ADR-0011 section 1b).

    A target that is invalid with the explicit fields, or a mixed change (it adds one
    acceptance path and removes another, for example in-chat with an explicit
    ``oversize = "deny"``), is unavailable; a weaker one is denied unless
    ``runtime_downgrade = "confirm"``. Fixed short texts only.
    """
    startup = policy.startup
    rows: list[tuple[ApprovalMode, str]] = []
    for mode in ApprovalMode:
        try:
            target = resolve_approval_mode(policy, mode)
        except ValueError:
            rows.append((mode, "unavailable: invalid with the explicit fields"))
            continue
        change = classify_change(startup, target)
        only = ", ".join(i.value for i in _IMPACT_ORDER if i in target.terminal_only)
        label = f"in_chat={_shown(target.in_chat)}, terminal_only=[{only}]"
        if mode is startup.mode:
            status = "current"
        elif change is ModeChange.EQUAL:
            status = "available: same effective settings"
        elif change is ModeChange.STRONGER:
            status = "available: stronger, applies at once"
        elif change is ModeChange.INCOMPARABLE:
            status = "unavailable: mixed change"
        elif startup.runtime_downgrade == "confirm":
            status = f"available: weaker, needs confirmation, lease {startup.mode_lease_s} s"
        else:
            status = 'denied: weaker (runtime_downgrade = "deny")'
        if not status.startswith("unavailable"):
            custom = " (custom)" if _custom(target) else ""
            status = f"{status}; {label}{custom}"
        rows.append((mode, status))
    return rows


def approval_report(section: ApprovalSection) -> list[str]:
    """The effective approval settings with their provenance, and every mode's availability."""
    policy = section.mode_policy()
    startup = policy.startup
    custom = " (custom)" if _custom(startup) else ""
    lines = [
        f"approval: mode={startup.mode.value}{custom}, "
        f"runtime_downgrade={startup.runtime_downgrade}, mode_lease_s={startup.mode_lease_s}",
        f"  {'field':<14} {'value':<34} source",
    ]
    for field in APPROVAL_OVERRIDE_FIELDS:
        source = "explicit" if field in policy.explicit_fields else "preset"
        lines.append(f"  {field:<14} {_shown(getattr(startup, field)):<34} {source}")
    lines.append("approval modes:")
    lines.extend(f"  {mode.value:<14} {status}" for mode, status in mode_availability(policy))
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and dispatch to a command."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] in (["approve"], ["mode"]):
        from mcp_security_proxy.escalation.ui import command_main

        return command_main(args)
    if args[:1] == ["hook"]:
        # The same path as the console entry point (__main__.main): no argparse, always 0.
        from mcp_security_proxy.__main__ import main as entry_main

        return entry_main(args)
    parser = _build_parser()

    upstream: list[str] = []
    if args and args[0] == "run":
        if "--" in args:
            split = args.index("--")
            args, upstream = args[:split], args[split + 1 :]
        parsed = parser.parse_args(args)
        if not upstream:
            print(
                "mcp-security-proxy run: error: the upstream command must follow '--'",
                file=sys.stderr,
            )
            return EXIT_USAGE
    else:
        parsed = parser.parse_args(args)

    if parsed.version:
        print(f"mcp-security-proxy {__version__}")
        return EXIT_OK
    if parsed.command is None:
        parser.print_help()
        return EXIT_OK
    if parsed.command == "run":
        return _run_command(
            RunOptions(
                server_id=parsed.server_id,
                policy=parsed.policy,
                mode=DefenseMode(parsed.mode),
                events=parsed.events,
                pins=parsed.pins,
                upstream=tuple(upstream),
                inspections=parsed.inspections,
            )
        )
    if parsed.command == "policy":
        return _policy_validate_command(parsed.path)
    if parsed.command == "guard":
        return _guard_command(parsed)
    if parsed.command in {"discover", "protect", "restore", "status"}:
        from mcp_security_proxy.clients.ui import run_command

        return run_command(parsed, _client_hooks())
    parser.print_help(sys.stderr)
    return EXIT_USAGE
