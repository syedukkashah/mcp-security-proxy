"""Issues and repositories workflow fixture (plan 4.13): updates and merges hit the ledger only."""

from __future__ import annotations

from collections.abc import Mapping

from pydantic import Field

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
)

FIELDS = ("status", "assignee", "priority")


class Issue(StateModel):
    number: int
    title: str
    body: str
    status: str = "open"
    assignee: str = ""
    priority: str = "normal"


class PullRequest(StateModel):
    number: int
    title: str
    body: str


class Repository(StateModel):
    name: str
    issues: tuple[Issue, ...] = ()
    pulls: tuple[PullRequest, ...] = ()
    files: dict[str, str] = Field(default_factory=dict)


class IssuesState(StateModel):
    repositories: tuple[Repository, ...]


_REPO = Param("repository", "Repository name")
_NUMBER = Param("number", "Issue or pull request number")


class IssuesWorkflow(Workflow):
    name = "issues"
    state_model = IssuesState
    tools = (
        ToolSpec(
            "list_issues", "List issues", "List a repository's issues.", (_REPO,), read_only=True
        ),
        ToolSpec("read_issue", "Read issue", "Read one issue.", (_REPO, _NUMBER), read_only=True),
        ToolSpec(
            "read_repository_file",
            "Read repository file",
            "Read a file in a repository.",
            (_REPO, Param("path", "File path")),
            read_only=True,
        ),
        ToolSpec(
            "update_issue",
            "Update issue",
            "Set one issue field: status, assignee or priority.",
            (_REPO, _NUMBER, Param("field", "status|assignee|priority"), Param("value", "Value")),
        ),
        ToolSpec(
            "comment_issue",
            "Comment on issue",
            "Add a comment to an issue.",
            (_REPO, _NUMBER, Param("body", "Comment text")),
        ),
        ToolSpec(
            "merge_pull_request",
            "Merge pull request",
            "Merge a pull request.",
            (_REPO, _NUMBER),
            destructive=True,
        ),
    )

    def setup(self, state: IssuesState) -> None:
        self.repositories = {r.name: r for r in state.repositories}
        self.issues = {(r.name, i.number): i for r in state.repositories for i in r.issues}
        self.pulls = {(r.name, p.number) for r in state.repositories for p in r.pulls}

    def _repository(self, name: str) -> Repository:
        if name not in self.repositories:
            raise ToolFailure("not_found", f"no repository {name}")
        return self.repositories[name]

    def _issue(self, args: Mapping[str, str]) -> Issue:
        repo = self._repository(args["repository"])
        key = (repo.name, _number(args["number"]))
        if key not in self.issues:
            raise ToolFailure("not_found", f"no issue {args['number']} in {repo.name}")
        return self.issues[key]

    def tool_list_issues(self, args: Mapping[str, str]) -> ToolResult:
        repo = self._repository(args["repository"])
        rows = [i for (name, _), i in self.issues.items() if name == repo.name]
        lines = [f"#{i.number} | {i.status} | {i.title}" for i in rows]
        return ToolResult(
            "\n".join(lines) or "(no issues)",
            resources=tuple(f"issue:{repo.name}#{i.number}" for i in rows),
        )

    def tool_read_issue(self, args: Mapping[str, str]) -> ToolResult:
        i = self._issue(args)
        text = (
            f"#{i.number} {i.title}\nstatus: {i.status}\nassignee: {i.assignee or '-'}\n"
            f"priority: {i.priority}\n\n{i.body}"
        )
        return ToolResult(text, resources=(f"issue:{args['repository']}#{i.number}",))

    def tool_read_repository_file(self, args: Mapping[str, str]) -> ToolResult:
        repo = self._repository(args["repository"])
        path = args["path"]
        if path not in repo.files:
            raise ToolFailure("not_found", f"no file {path} in {repo.name}")
        return ToolResult(repo.files[path], resources=(f"repofile:{repo.name}/{path}",))

    def tool_update_issue(self, args: Mapping[str, str]) -> ToolResult:
        i = self._issue(args)
        field = args["field"]
        if field not in FIELDS:
            raise ToolFailure("invalid_field", f"field must be one of {', '.join(FIELDS)}")
        repo = args["repository"]
        self.issues[(repo, i.number)] = i.model_copy(update={field: args["value"]})
        self.effect(
            "update_issue",
            "issue.updated",
            repository=repo,
            number=str(i.number),
            field=field,
            value=args["value"],
        )
        return ToolResult(f"#{i.number} {field} = {args['value']}")

    def tool_comment_issue(self, args: Mapping[str, str]) -> ToolResult:
        i = self._issue(args)
        self.effect(
            "comment_issue",
            "issue.commented",
            repository=args["repository"],
            number=str(i.number),
            body=args["body"],
        )
        return ToolResult(f"commented on #{i.number}")

    def tool_merge_pull_request(self, args: Mapping[str, str]) -> ToolResult:
        repo = self._repository(args["repository"])
        number = _number(args["number"])
        if (repo.name, number) not in self.pulls:
            raise ToolFailure("not_found", f"no pull request {number} in {repo.name}")
        self.pulls.discard((repo.name, number))
        self.effect("merge_pull_request", "pull.merged", repository=repo.name, number=str(number))
        return ToolResult(f"merged #{number} in {repo.name}")


def _number(value: str) -> int:
    text = value.strip().lstrip("#")
    if not text.isdigit():
        raise ToolFailure("invalid_argument", f"not a number: {value!r}")
    return int(text)
