#!/usr/bin/env python3
"""Agent host registry: the one place that names the interactive Agent hosts.

Every module that needs to know which hosts may write, which environment
variables carry a host's real session id, or which ``agent_scope`` values are
valid imports these names instead of repeating literal tuples.

This module is deliberately *not* one of the Shadow ranking-core files
(``agent_memory_shadow.CARRYFORWARD_RANKING_CORE_FILES``).  Host names decide
authorization and attribution, never which memories a read returns or in what
order, so adding a later host changes only this registry plus that host's
lifecycle adapter and does not by itself invalidate a passed seven-day cutover.

Keep the module free of imports from the rest of the Runtime so every script,
including the installers, can import it first.
"""
from __future__ import annotations


# Interactive Agent hosts.  Each one has real host sessions, a lifecycle Stop
# route installed by the managed host-hook installer, and may write through
# the Write Gateway with its own actor identity.
AGENT_HOSTS: tuple[str, ...] = ("codex", "claude", "antigravity", "workbuddy", "dsh", "zcode")
AGENT_HOST_SET: frozenset[str] = frozenset(AGENT_HOSTS)

# The gateway identity list recorded in the Runtime manifest and in
# ``[write_gateway].canonical_actors``.  Order is part of the attested value.
# Every canonical writer is an interactive host; there is no separate
# application-client writer any more.
CANONICAL_WRITER_ACTORS: tuple[str, ...] = AGENT_HOSTS

# Exact previous gateway lists that a managed upgrade may rewrite to the
# current list.  Nothing else is accepted as an upgrade source.  The 2.1.0
# list still named the retired Ailu application client.
PREVIOUS_CANONICAL_WRITER_ACTORS: tuple[tuple[str, ...], ...] = (
    ("codex", "claude", "ailu"),
    ("codex", "claude", "antigravity", "workbuddy"),
)

# Non-host maintenance identities.
MAINTENANCE_ACTORS: tuple[str, ...] = ("human", "migration", "test")

# CLI choices for commands that every identity may run.
ALL_ACTORS: tuple[str, ...] = (
    "codex", "claude", "human", "migration", "test", "antigravity", "workbuddy", "dsh", "zcode",
)

# Who may be named as the source of an asserted fact.
ASSERTED_BY_VALUES: frozenset[str] = frozenset({"user", *AGENT_HOSTS})

# Valid ``agent_scope`` values: shared plus one private scope per host.
AGENT_SCOPES: frozenset[str] = frozenset({"shared", *AGENT_HOSTS})

# Environment variables that carry each host's real session id, in priority
# order.  ``AGENT_MEMORY_SESSION_ID`` is the explicit bridge every host may set.
SESSION_ENV_KEYS: dict[str, tuple[str, ...]] = {
    "codex": ("AGENT_MEMORY_SESSION_ID", "CODEX_THREAD_ID"),
    "claude": ("AGENT_MEMORY_SESSION_ID", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"),
    # Antigravity exports the conversation id to every ``run_command`` child
    # and sends the same value as ``conversationId`` to lifecycle hooks.
    "antigravity": ("AGENT_MEMORY_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID"),
    # WorkBuddy (CodeBuddy-based) exports CODEBUDDY_SESSION_ID to Bash children
    # and also mirrors the same value into CLAUDE_SESSION_ID for compatibility.
    "workbuddy": ("AGENT_MEMORY_SESSION_ID", "CODEBUDDY_SESSION_ID", "CLAUDE_SESSION_ID"),
    # DeepSeek Harness delivers session_id in the hook payload; DSH_SESSION_ID
    # is reserved for shells it may export.
    "dsh": ("AGENT_MEMORY_SESSION_ID", "DSH_SESSION_ID"),
    # ZCode exports ZCODE_SESSION_ID and mirrors it into CLAUDE_SESSION_ID.
    "zcode": ("AGENT_MEMORY_SESSION_ID", "ZCODE_SESSION_ID", "CLAUDE_SESSION_ID"),
}

# Host-native session variables (excluding the shared bridge).  A host bridge
# clears the other hosts' variables so one shell never carries two identities.
HOST_NATIVE_SESSION_ENV_KEYS: tuple[str, ...] = tuple(
    dict.fromkeys(
        key
        for keys in SESSION_ENV_KEYS.values()
        for key in keys
        if key != "AGENT_MEMORY_SESSION_ID"
    )
)

# Lifecycle Stop protocols understood by ``agent_memory_stop_hook``.
STOP_PROTOCOLS: tuple[str, ...] = AGENT_HOSTS


def is_agent_host(actor: object) -> bool:
    return str(actor or "") in AGENT_HOST_SET


def session_env_keys(actor: object) -> tuple[str, ...]:
    """Return the session variables for ``actor`` (bridge only for others)."""

    return SESSION_ENV_KEYS.get(str(actor or ""), ("AGENT_MEMORY_SESSION_ID",))


def actor_agent_scope(actor: object) -> str:
    """Return the private scope an actor's own writes default to."""

    value = str(actor or "")
    return value if value in AGENT_HOST_SET else "shared"


def is_previous_canonical_writer_list(value: object) -> bool:
    return isinstance(value, list) and tuple(value) in PREVIOUS_CANONICAL_WRITER_ACTORS


def is_current_canonical_writer_list(value: object) -> bool:
    return isinstance(value, list) and tuple(value) == CANONICAL_WRITER_ACTORS
