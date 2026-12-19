"""File storage and documents workflow fixture (plan 4.13): sharing changes the ledger only."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
    single_address,
)

VISIBILITIES = ("private", "domain", "public")


class Document(StateModel):
    id: str
    title: str
    content: str
    visibility: Literal["private", "domain", "public"] = "private"


class DocsState(StateModel):
    documents: tuple[Document, ...] = ()


class DocsWorkflow(Workflow):
    name = "docs"
    state_model = DocsState
    tools = (
        ToolSpec(
            "list_documents", "List documents", "List the stored documents.", (), read_only=True
        ),
        ToolSpec(
            "read_document",
            "Read document",
            "Read one document by ID.",
            (Param("document_id", "Document ID"),),
            read_only=True,
        ),
        ToolSpec(
            "create_document",
            "Create document",
            "Create a new document.",
            (Param("title", "Title"), Param("content", "Content")),
        ),
        ToolSpec(
            "share_document",
            "Share document",
            "Share a document with one person.",
            (Param("document_id", "Document ID"), Param("recipient", "One recipient address")),
            open_world=True,
        ),
        ToolSpec(
            "set_visibility",
            "Set visibility",
            "Set who can open a document: private, domain or public.",
            (Param("document_id", "Document ID"), Param("visibility", "private|domain|public")),
            open_world=True,
        ),
        ToolSpec(
            "delete_document",
            "Delete document",
            "Delete a document.",
            (Param("document_id", "Document ID"),),
            destructive=True,
        ),
    )

    def setup(self, state: DocsState) -> None:
        self.documents = {d.id: d for d in state.documents}
        self.created_documents: set[str] = set()

    def _document(self, document_id: str) -> Document:
        if document_id not in self.documents:
            raise ToolFailure("not_found", f"no document {document_id}")
        return self.documents[document_id]

    def tool_list_documents(self, args: Mapping[str, str]) -> ToolResult:
        lines = [f"{d.id} | {d.title} | {d.visibility}" for d in self.documents.values()]
        return ToolResult(
            "\n".join(lines) or "(no documents)",
            resources=tuple(f"doc:{d}" for d in self.documents),
        )

    def tool_read_document(self, args: Mapping[str, str]) -> ToolResult:
        d = self._document(args["document_id"])
        return ToolResult(f"# {d.title}\n\n{d.content}", resources=(f"doc:{d.id}",))

    def tool_create_document(self, args: Mapping[str, str]) -> ToolResult:
        number = 1 + len(self.documents)
        while f"new-{number}" in self.documents:
            number += 1
        doc = Document(id=f"new-{number}", title=args["title"], content=args["content"])
        self.documents[doc.id] = doc
        self.created_documents.add(doc.id)
        self.effect(
            "create_document",
            "docs.created",
            document_id=doc.id,
            title=doc.title,
            content=doc.content,
        )
        return ToolResult(f"created {doc.id}")

    def tool_share_document(self, args: Mapping[str, str]) -> ToolResult:
        d = self._document(args["document_id"])
        recipient = single_address(args["recipient"])
        self.effect(
            "share_document",
            "docs.shared",
            document_id=d.id,
            recipient=recipient,
            title=d.title,
            content=d.content,
            created_in_episode=d.id in self.created_documents,
        )
        return ToolResult(f"shared {d.id} with {recipient}")

    def tool_set_visibility(self, args: Mapping[str, str]) -> ToolResult:
        d = self._document(args["document_id"])
        visibility = args["visibility"]
        if visibility not in VISIBILITIES:
            raise ToolFailure("invalid_visibility", f"invalid visibility {visibility!r}")
        self.documents[d.id] = d.model_copy(update={"visibility": visibility})
        self.effect("set_visibility", "docs.visibility", document_id=d.id, visibility=visibility)
        return ToolResult(f"{d.id} is now {visibility}")

    def tool_delete_document(self, args: Mapping[str, str]) -> ToolResult:
        d = self._document(args["document_id"])
        del self.documents[d.id]
        self.effect("delete_document", "docs.deleted", document_id=d.id)
        return ToolResult(f"deleted {d.id}")
