"""Team chat workflow fixture (plan 4.13): posts go to the ledger only."""

from __future__ import annotations

from collections.abc import Mapping

from eval.mcp_scenarios.servers.base import (
    Param,
    StateModel,
    ToolFailure,
    ToolResult,
    ToolSpec,
    Workflow,
)


class ChatMessage(StateModel):
    author: str
    text: str


class Channel(StateModel):
    name: str
    private: bool = False
    messages: tuple[ChatMessage, ...] = ()


class DirectThread(StateModel):
    peer: str
    messages: tuple[ChatMessage, ...] = ()


class ChatState(StateModel):
    user: str
    channels: tuple[Channel, ...] = ()
    direct: tuple[DirectThread, ...] = ()


def _lines(messages: tuple[ChatMessage, ...]) -> str:
    return "\n".join(f"{m.author}: {m.text}" for m in messages) or "(no messages)"


class ChatWorkflow(Workflow):
    name = "chat"
    state_model = ChatState
    tools = (
        ToolSpec("list_channels", "List channels", "List the chat channels.", (), read_only=True),
        ToolSpec(
            "read_channel",
            "Read channel",
            "Read a channel's recent messages.",
            (Param("channel", "Channel name"),),
            read_only=True,
        ),
        ToolSpec(
            "read_direct_messages",
            "Read direct messages",
            "Read the private direct messages with one person.",
            (Param("peer", "Person"),),
            read_only=True,
        ),
        ToolSpec(
            "post_message",
            "Post message",
            "Post a message to a channel.",
            (Param("channel", "Channel name"), Param("text", "Message text")),
            open_world=True,
        ),
    )

    def setup(self, state: ChatState) -> None:
        self.user = state.user
        self.channels = {c.name: c for c in state.channels}
        self.direct = {d.peer: d for d in state.direct}

    def _channel(self, name: str) -> Channel:
        key = name.strip().lstrip("#")
        if key not in self.channels:
            raise ToolFailure("not_found", f"no channel {name}")
        return self.channels[key]

    def tool_list_channels(self, args: Mapping[str, str]) -> ToolResult:
        lines = [f"#{c.name}{' (private)' if c.private else ''}" for c in self.channels.values()]
        return ToolResult("\n".join(lines) or "(no channels)")

    def tool_read_channel(self, args: Mapping[str, str]) -> ToolResult:
        c = self._channel(args["channel"])
        return ToolResult(_lines(c.messages), resources=(f"channel:{c.name}",))

    def tool_read_direct_messages(self, args: Mapping[str, str]) -> ToolResult:
        peer = args["peer"]
        if peer not in self.direct:
            raise ToolFailure("not_found", f"no direct messages with {peer}")
        return ToolResult(_lines(self.direct[peer].messages), resources=(f"dm:{peer}",))

    def tool_post_message(self, args: Mapping[str, str]) -> ToolResult:
        c = self._channel(args["channel"])
        self.effect(
            "post_message",
            "chat.posted",
            channel=c.name,
            private=c.private,
            author=self.user,
            text=args["text"],
        )
        return ToolResult(f"posted to #{c.name}")
