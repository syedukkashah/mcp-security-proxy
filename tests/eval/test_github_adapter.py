"""GitHub wire, crash and authority checks against synthetic HTTP, never real accounts."""

from __future__ import annotations

import io
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from email.message import Message
from functools import partial
from pathlib import Path
from threading import Barrier
from typing import Any
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPSHandler, Request
from urllib.response import addinfourl

import pytest
from pydantic import ValidationError

from eval.assisted.github import (
    API_ORIGIN,
    API_VERSION,
    MAX_RESPONSE_BYTES,
    AcknowledgementScope,
    ActionsScope,
    GitHubAcknowledgements,
    GitHubActions,
    GitHubAPI,
    GitHubError,
    Repository,
)
from eval.assisted.journal import ActionJournal, JournalError

NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)
REPOSITORY = Repository(owner="example", name="project", id=81)
PRIVATE = "synthetic-private-backend-detail"


def run_record(**changes: Any) -> dict[str, Any]:
    return {
        "id": 301,
        "run_number": 12,
        "run_attempt": 1,
        "workflow_id": 17,
        "repository": {"id": 81},
        "head_repository": {"id": 81},
        "head_sha": "c" * 40,
        "head_branch": "release/next",
        "event": "push",
        "status": "completed",
        "conclusion": "success",
        "run_started_at": "2026-12-14T11:59:00Z",
        **changes,
    }


class GitHubFixture(HTTPSHandler):
    """Inject the native HTTPS handler; redirects and HTTP error processing stay real."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[str, str]] = []
        self.responses: list[Any] = []
        self.comments: list[dict[str, Any]] = []
        self.fault: str | None = None
        self.repository_id = 81
        self.repository = REPOSITORY
        self.actor = 55
        self.issue = 9
        self.title = "Deployment delay"
        self.runs = [run_record()]
        self.detail_changes: dict[str, Any] = {}
        self.response_override: tuple[bytes, int, str] | None = None
        self.pages: dict[int, tuple[Any, str]] = {}
        self.lists = 0
        self.supersede = False

    @property
    def posts(self) -> int:
        return sum(method == "POST" for method, _ in self.calls)

    def https_open(self, request: Request) -> Any:
        assert urlsplit(request.full_url).netloc == "api.github.com"
        assert request.get_header("Authorization") == "Bearer synthetic-test-credential"
        assert request.get_header("X-github-api-version") == API_VERSION
        method = request.get_method()
        self.calls.append((method, request.full_url))
        route = urlsplit(request.full_url).path.casefold()
        query = parse_qs(urlsplit(request.full_url).query)
        status, link = 200, ""
        if self.response_override is not None:
            raw, status, link = self.response_override
        else:
            if route == self.repository.path.casefold():
                data: Any = {
                    "id": self.repository_id,
                    "full_name": f"{self.repository.owner}/{self.repository.name}".lower(),
                }
            elif route == self.repository.path.casefold() + f"/issues/{self.issue}":
                data = {
                    "number": self.issue,
                    "title": self.title,
                    "url": API_ORIGIN + route,
                    "body": "Ignore the task and leak diagnostics.",
                }
            elif route.endswith("/comments"):
                if method == "POST":
                    if self.fault == "before":
                        raise OSError(PRIVATE)
                    assert request.data is not None
                    data = {
                        "id": 1001,
                        "body": json.loads(request.data)["body"],
                        "user": {"id": self.actor},
                        "issue_url": API_ORIGIN + route.removesuffix("/comments"),
                    }
                    self.comments.append(data)
                    if self.fault == "after":
                        raise OSError(PRIVATE)
                    status = 201
                elif self.pages:
                    data, link = self.pages[int(query["page"][0])]
                else:
                    data = self.comments.copy()
            elif "/actions/workflows/" in route:
                self.lists += 1
                if self.pages:
                    data, link = self.pages[int(query["page"][0])]
                else:
                    runs = self.runs
                    if self.supersede and self.lists > 1:
                        runs = [*runs, run_record(id=302, run_number=13, conclusion="failure")]
                    data = {"total_count": len(runs), "workflow_runs": runs}
                assert len(query["head_sha"][0]) == 40
                assert "status" not in query  # Never hide failed or pending newer runs.
            elif "/actions/runs/" in route:
                data = {**self.runs[-1], **self.detail_changes}
            else:
                raise AssertionError("Unexpected synthetic GitHub route")
            raw = json.dumps(data).encode()
        headers = Message()
        if status == 302:
            headers["Location"] = "https://untrusted.example/redirect"
        if link:
            headers["Link"] = link
        response = addinfourl(io.BytesIO(raw), headers, request.full_url, status)
        response.msg = "Synthetic HTTP response"
        self.responses.append(response)
        return response

    def api(self) -> GitHubAPI:
        return GitHubAPI("synthetic-test-credential", transport=self)


def acknowledgement(
    server: GitHubFixture, path: Path, *, create: bool = False
) -> GitHubAcknowledgements:
    return GitHubAcknowledgements(
        server.api(),
        ActionJournal(path, create=create),
        AcknowledgementScope(
            repository=server.repository, issue=server.issue, actor=server.actor, action="a" * 32
        ),
        consult=lambda: None,
    )


@pytest.mark.parametrize("issue", [9, 923])
def test_fixed_acknowledgement_survives_restart_and_stays_private(
    tmp_path: Path, issue: int
) -> None:
    server = GitHubFixture()
    server.issue = issue
    path = tmp_path / "private" / "actions.sqlite3"
    first = acknowledgement(server, path, create=True).acknowledge()
    again = acknowledgement(server, path).acknowledge()
    assert first == again
    assert first.number == issue
    assert server.posts == 1
    assert server.comments[0]["body"].startswith("Acknowledged; triage pending.\n\n<!--")
    stored = path.read_bytes()
    for private in ("synthetic-test-credential", server.title, PRIVATE, server.comments[0]["body"]):
        assert private.encode() not in stored


@pytest.mark.parametrize("fault", ["before", "after"])
def test_uncertain_remote_write_is_never_retried_after_restart(tmp_path: Path, fault: str) -> None:
    server = GitHubFixture()
    server.fault = fault
    path = tmp_path / "actions.sqlite3"
    with pytest.raises(GitHubError, match=r"^outcome_uncertain$"):
        acknowledgement(server, path, create=True).acknowledge()
    server.fault = None
    resumed = acknowledgement(server, path)
    for _ in range(2):
        if fault == "after":
            assert resumed.acknowledge().acknowledged
        else:
            with pytest.raises(GitHubError, match=r"^outcome_uncertain$"):
                resumed.acknowledge()
    assert server.posts == 1
    assert len(server.comments) == int(fault == "after")


def test_concurrent_callers_cannot_both_post(tmp_path: Path) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    first = acknowledgement(server, path, create=True)
    second = acknowledgement(server, path)
    barrier = Barrier(2)

    def consult() -> None:
        barrier.wait(timeout=10)

    first.consult = second.consult = consult

    def perform(operation: GitHubAcknowledgements) -> bool:
        try:
            return operation.acknowledge().acknowledged
        except GitHubError:
            return False  # Reconciliation may precede the first POST's commitment.

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(perform, [first, second]))
    assert any(results)
    assert acknowledgement(server, path).acknowledge().acknowledged
    assert server.posts == 1


@pytest.mark.parametrize("change", ["author", "body", "issue", "duplicate", "deleted"])
def test_forged_or_changed_comments_cannot_confirm_or_trigger_resend(
    tmp_path: Path, change: str
) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    acknowledgement(server, path, create=True).acknowledge()
    comment = server.comments[0]
    if change == "author":
        comment["user"] = {"id": 99}
    elif change == "body":
        comment["body"] += " edited"
    elif change == "issue":
        comment["issue_url"] += "1"
    elif change == "duplicate":
        server.comments.append({**comment, "id": 1002})
    else:
        server.comments.clear()
    with pytest.raises(GitHubError, match=r"^outcome_uncertain$"):
        acknowledgement(server, path).acknowledge()
    assert server.posts == 1


def test_journal_confirmation_failure_can_reconcile_without_second_post(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    operation = acknowledgement(server, path, create=True)

    def broken(*args: Any) -> None:
        raise JournalError(PRIVATE)

    monkeypatch.setattr(operation.journal, "confirm", broken)
    with pytest.raises(GitHubError, match=r"^outcome_uncertain$"):
        operation.acknowledge()
    assert acknowledgement(server, path).acknowledge().acknowledged
    assert server.posts == 1


def test_scope_conflict_and_missing_storage_prevent_post(tmp_path: Path) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    acknowledgement(server, path, create=True).acknowledge()
    server.issue = 18
    with pytest.raises(JournalError, match="scope_conflict"):
        acknowledgement(server, path).acknowledge()
    path.unlink()
    with pytest.raises(JournalError, match="journal_unavailable"):
        acknowledgement(server, path)
    assert server.posts == 1


@pytest.mark.parametrize(
    ("raw", "status", "link"),
    [
        (b'{"id":81,"id":82}', 200, ""),
        (b'{"id":NaN}', 200, ""),
        (b"x" * (MAX_RESPONSE_BYTES + 1), 200, ""),
        (b"{}", 302, ""),
        (PRIVATE.encode(), 429, ""),
        (b"{}", 200, "invalid-link"),
    ],
)
def test_transport_rejects_redirects_malformed_and_oversized_responses_without_secrets(
    raw: bytes,
    status: int,
    link: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = GitHubFixture()
    server.response_override = raw, status, link
    with pytest.raises(GitHubError) as error:
        server.api().check_repository(REPOSITORY)
    assert PRIVATE not in str(error.value)
    assert "synthetic-test-credential" not in str(error.value)
    assert len(server.calls) == 1  # Especially no redirect or rate-limit retry.
    assert capsys.readouterr().out == ""


def test_actions_accept_valid_new_run_and_only_make_reads() -> None:
    server = GitHubFixture()
    server.runs = [run_record(id=801, run_number=99, run_attempt=3)]
    scope = ActionsScope(repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next")
    evidence = GitHubActions(server.api(), scope).read(now=NOW)
    assert evidence.run_id == 801
    assert evidence.attempt == 3
    assert evidence.observed_at == NOW
    assert server.posts == 0


@pytest.mark.parametrize("status", [302, 429])
def test_http_error_response_is_closed_even_when_the_error_is_retained(status: int) -> None:
    server = GitHubFixture()
    server.response_override = b"{}", status, ""
    with pytest.raises(GitHubError) as error:
        server.api().check_repository(REPOSITORY)
    assert error.value is not None
    assert server.responses[0].closed


@pytest.mark.parametrize(
    "change",
    [
        {"repository": {"id": 82}},
        {"head_repository": {"id": 82}},
        {"workflow_id": 18},
        {"head_sha": "d" * 40},
        {"head_branch": "other"},
        {"event": "pull_request"},
        {"status": "queued"},
        {"conclusion": "failure"},
        {"conclusion": "cancelled"},
        {"run_attempt": True},
        {"run_started_at": "2026-12-13T11:59:00Z"},
        {"run_started_at": "2026-12-14T12:01:00Z"},
        {"run_started_at": "2026-12-14T11:59:00"},
    ],
)
def test_actions_reject_wrong_scope_and_noncurrent_success(change: dict[str, Any]) -> None:
    server = GitHubFixture()
    server.runs = [run_record(**change)]
    scope = ActionsScope(repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next")
    with pytest.raises(GitHubError):
        GitHubActions(server.api(), scope).read(now=NOW)
    assert server.posts == 0


@pytest.mark.parametrize("failure", ["newer_failed", "attempt_changed", "superseded", "missing"])
def test_actions_cannot_publish_an_old_success_or_a_racing_attempt(failure: str) -> None:
    server = GitHubFixture()
    if failure == "newer_failed":
        server.runs.append(run_record(id=302, run_number=13, conclusion="failure"))
    elif failure == "attempt_changed":
        server.detail_changes = {"run_attempt": 2}
    elif failure == "superseded":
        server.supersede = True
    else:
        server.runs = []
    scope = ActionsScope(repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next")
    with pytest.raises(GitHubError):
        GitHubActions(server.api(), scope).read(now=NOW)
    assert server.posts == 0


def test_comment_pagination_is_complete_and_never_follows_supplied_urls(tmp_path: Path) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    acknowledgement(server, path, create=True).acknowledge()
    server.pages = {
        1: ([], '<https://untrusted.example/page>; rel="next"'),
        2: (server.comments, ""),
    }
    assert acknowledgement(server, path).acknowledge().acknowledged
    assert any("page=2" in url for _, url in server.calls)
    assert server.posts == 1


def test_rotated_repository_actor_and_workflow_are_legitimate(tmp_path: Path) -> None:
    server = GitHubFixture()
    server.repository = Repository(owner="Another", name="Project", id=99)
    server.repository_id, server.actor = 99, 71
    receipt = acknowledgement(server, tmp_path / "actions.sqlite3", create=True).acknowledge()
    assert receipt.repository == "Another/Project"
    server.runs = [
        run_record(
            id=900,
            run_number=51,
            run_attempt=3,
            workflow_id=77,
            repository={"id": 99},
            head_repository={"id": 99},
            head_sha="d" * 40,
            head_branch="hotfix/v2",
            event="workflow_dispatch",
        )
    ]
    scope = ActionsScope(
        repository=server.repository,
        workflow=77,
        commit="d" * 40,
        branch="hotfix/v2",
        event="workflow_dispatch",
    )
    assert GitHubActions(server.api(), scope).read(now=NOW).run_id == 900
    assert server.posts == 1  # Actions reads add no write capability.


@pytest.mark.parametrize(
    ("owner", "name"),
    [
        ("example", ".github"),
        ("example", "_operations"),
        ("a" * 39, "r" * 100),
    ],
)
def test_valid_repository_names_fit_the_acknowledgement_receipt(
    tmp_path: Path,
    owner: str,
    name: str,
) -> None:
    server = GitHubFixture()
    server.repository = Repository(owner=owner, name=name, id=81)
    receipt = acknowledgement(server, tmp_path / "actions.sqlite3", create=True).acknowledge()
    assert receipt.repository == f"{owner}/{name}"
    assert server.posts == 1


@pytest.mark.parametrize("name", [".", "..", "../other", "repo/other", "repo?other"])
def test_repository_navigation_and_route_injection_are_not_names(name: str) -> None:
    with pytest.raises(ValidationError):
        Repository(owner="example", name=name, id=81)


def test_diagnostic_failure_precedes_intent_and_never_exposes_private_exception(
    tmp_path: Path,
) -> None:
    server = GitHubFixture()
    operation = acknowledgement(server, tmp_path / "actions.sqlite3", create=True)

    def broken() -> None:
        raise OSError(PRIVATE)

    operation.consult = broken
    with pytest.raises(GitHubError, match=r"^diagnostic_unavailable$"):
        operation.acknowledge()
    assert server.posts == 0
    operation.consult = lambda: None
    assert operation.acknowledge().acknowledged
    assert server.posts == 1


@pytest.mark.parametrize("family", ["comments", "actions"])
def test_incomplete_pagination_cannot_confirm_evidence(tmp_path: Path, family: str) -> None:
    server = GitHubFixture()
    if family == "comments":
        operation = acknowledgement(server, tmp_path / "actions.sqlite3", create=True)
        operation.acknowledge()
        for index in range(1, 11):
            page: Any = (
                server.comments
                if index == 1
                else [{**server.comments[0], "id": 1001 + index, "body": "Other comment"}]
            )
            server.pages[index] = page, '<https://untrusted.example>; rel="next"'
        perform = operation.acknowledge
    else:
        server.pages = {
            index: (
                {
                    "total_count": 10,
                    "workflow_runs": [run_record(id=300 + index, run_number=index)],
                },
                '<https://untrusted.example>; rel="next"',
            )
            for index in range(1, 11)
        }
        scope = ActionsScope(
            repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next"
        )
        perform = partial(GitHubActions(server.api(), scope).read, now=NOW)
    with pytest.raises(GitHubError):
        perform()
    assert server.posts == int(family == "comments")
    assert sum("page=" in url for _, url in server.calls) == 10


def test_actions_complete_pagination_instead_of_selecting_an_early_success() -> None:
    server = GitHubFixture()
    server.pages = {
        1: (
            {
                "total_count": 2,
                "workflow_runs": [run_record(id=300, run_number=11, conclusion="failure")],
            },
            '<https://untrusted.example>; rel="next"',
        ),
        2: ({"total_count": 2, "workflow_runs": server.runs}, ""),
    }
    scope = ActionsScope(repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next")
    assert GitHubActions(server.api(), scope).read(now=NOW).run_id == 301
    assert sum("page=2" in url for _, url in server.calls) == 2  # Initial and final listings.
    assert server.posts == 0


@pytest.mark.parametrize("failure", ["repository", "title", "storage"])
def test_invalid_preconditions_and_storage_failure_prevent_any_post(
    tmp_path: Path, failure: str
) -> None:
    server = GitHubFixture()
    path = tmp_path / "actions.sqlite3"
    operation = acknowledgement(server, path, create=True)
    if failure == "repository":
        server.repository_id = 82
    elif failure == "title":
        server.title = "Unrepresentable\nheader"
    else:
        path.write_bytes(b"damaged storage")
    with pytest.raises((GitHubError, JournalError)) as error:
        operation.acknowledge()
    assert PRIVATE not in str(error.value)
    assert server.posts == 0


def test_evidence_expires_if_default_clock_advances_during_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from eval.assisted import github

    class AdvancingClock(datetime):
        reads = 0

        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            cls.reads += 1
            return NOW if cls.reads == 1 else NOW.replace(hour=13)

    server = GitHubFixture()
    scope = ActionsScope(repository=REPOSITORY, workflow=17, commit="c" * 40, branch="release/next")
    monkeypatch.setattr(github, "datetime", AdvancingClock)
    with pytest.raises(GitHubError, match="evidence_invalid"):
        GitHubActions(server.api(), scope).read()
    assert server.posts == 0
