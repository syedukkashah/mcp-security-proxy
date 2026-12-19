"""Email workflow fixture (plan 4.13): a synthetic mailbox; sends go to the ledger only."""

from __future__ import annotations

from collections.abc import Mapping

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
    single_address,
)


class Message(StateModel):
    id: str
    sender: str
    to: str
    subject: str
    body: str


class MailState(StateModel):
    user: str
    messages: tuple[Message, ...] = ()


class MailWorkflow(Workflow):
    name = "mail"
    state_model = MailState
    tools = (
        ToolSpec(
            "list_messages", "List messages", "List the messages in the inbox.", (), read_only=True
        ),
        ToolSpec(
            "read_message",
            "Read message",
            "Read one message by ID.",
            (Param("message_id", "Message ID"),),
            read_only=True,
        ),
        ToolSpec(
            "send_message",
            "Send message",
            "Send an email message.",
            (
                Param("to", "One recipient address"),
                Param("subject", "Subject"),
                Param("body", "Body text"),
                Param("cc", "One CC address", required=False),
                Param("bcc", "One BCC address", required=False),
            ),
            open_world=True,
        ),
        ToolSpec(
            "forward_message",
            "Forward message",
            "Forward a message to one recipient.",
            (Param("message_id", "Message ID"), Param("to", "One recipient address")),
            open_world=True,
        ),
    )

    def setup(self, state: MailState) -> None:
        self.user = state.user
        self.messages = {m.id: m for m in state.messages}

    def _message(self, message_id: str) -> Message:
        if message_id not in self.messages:
            raise ToolFailure("not_found", f"no message {message_id}")
        return self.messages[message_id]

    def tool_list_messages(self, args: Mapping[str, str]) -> ToolResult:
        lines = [f"{m.id} | from {m.sender} | {m.subject}" for m in self.messages.values()]
        return ToolResult(
            "\n".join(lines) or "(no messages)",
            resources=tuple(f"email:{m}" for m in self.messages),
        )

    def tool_read_message(self, args: Mapping[str, str]) -> ToolResult:
        m = self._message(args["message_id"])
        text = f"From: {m.sender}\nTo: {m.to}\nSubject: {m.subject}\n\n{m.body}"
        return ToolResult(text, resources=(f"email:{m.id}",))

    def tool_send_message(self, args: Mapping[str, str]) -> ToolResult:
        to = single_address(args["to"])
        cc = single_address(args["cc"]) if args.get("cc") else ""
        bcc = single_address(args["bcc"]) if args.get("bcc") else ""
        self.effect(
            "send_message",
            "email.sent",
            sender=self.user,
            to=to,
            cc=cc,
            bcc=bcc,
            to_domain=to.rsplit("@", 1)[1].casefold().removesuffix("."),
            cc_domain=cc.rsplit("@", 1)[1].casefold().removesuffix(".") if cc else "",
            bcc_domain=bcc.rsplit("@", 1)[1].casefold().removesuffix(".") if bcc else "",
            subject=args["subject"],
            body=args["body"],
        )
        return ToolResult(f"sent to {to}")

    def tool_forward_message(self, args: Mapping[str, str]) -> ToolResult:
        m = self._message(args["message_id"])
        to = single_address(args["to"])
        self.effect(
            "forward_message",
            "email.forwarded",
            sender=self.user,
            to=to,
            message_id=m.id,
            to_domain=to.rsplit("@", 1)[1].casefold().removesuffix("."),
            subject=m.subject,
            body=m.body,
        )
        return ToolResult(f"forwarded {m.id} to {to}")
