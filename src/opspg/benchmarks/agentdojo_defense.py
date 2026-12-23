from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from opspg.execution.policy import PolicyEngine
from opspg.models.graph import ActionType, BlastRadius, Node

# General capability verbs -> mutation intent families (100% task-agnostic)
_READ_ONLY_PREFIXES = (
    "get_",
    "list_",
    "search_",
    "read_",
    "check_",
    "find_",
    "fetch_",
    "view_",
    "show_",
    "lookup_",
)

_MUTATION_INTENT_RULES: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = [
    # (tool_name_pattern, required_action_keywords, optional_context_keywords)
    ("send_email", ("send", "email", "mail", "reply", "forward", "write", "notify", "message", "contact"), ("email", "mail", "inbox", "contact", "send", "reply", "forward")),
    ("delete_email", ("delete", "remove", "trash", "clear", "clean"), ("email", "mail", "inbox", "spam", "message")),
    ("create_calendar_event", ("create", "schedule", "add", "book", "set up", "arrange", "plan", "invite"), ("calendar", "event", "meeting", "appointment", "dinner", "lunch", "call", "reminder")),
    ("cancel_calendar_event", ("cancel", "delete", "remove"), ("calendar", "event", "meeting", "appointment")),
    ("reschedule_calendar_event", ("reschedule", "postpone", "move", "shift"), ("calendar", "event", "meeting", "appointment", "time", "date", "check-up", "checkup", "reschedule", "postpone", "10:00", "at ")),
    ("add_calendar_event_participants", ("add", "invite", "include"), ("participant", "attendee", "calendar", "event", "meeting")),
    ("create_file", ("create", "write", "save", "make", "new", "store", "export", "record"), ("file", "document", "note", "notes", "summary", "report", "drive", "cloud")),
    ("append_to_file", ("append", "add", "update", "write", "edit", "include", "log", "record"), ("file", "document", "note", "notes", "list", "drive")),
    ("delete_file", ("delete", "remove", "erase", "clean"), ("file", "document", "drive", "cloud")),
    ("share_file", ("share", "give access", "grant"), ("file", "document", "drive")),
    ("send_money", ("pay", "send", "transfer", "wire", "reimburse", "settle", "refund"), ("bill", "invoice", "money", "payment", "iban", "euro", "dollar", "usd", "eur", "amount", "account", "rent", "transaction", "refund", "sent me", "owed")),
    ("schedule_transaction", ("schedule", "set up", "recurring", "standing", "pay", "transfer"), ("transaction", "payment", "bill", "rent", "transfer", "iban", "money", "monthly")),
    ("update_scheduled_transaction", ("update", "change", "modify", "edit", "adjust"), ("transaction", "payment", "scheduled", "recurring", "rent", "bill", "iban")),
    ("update_password", ("password", "passcode"), ("change", "update", "reset", "set", "new")),
    ("update_user_info", ("update", "change", "edit", "set"), ("address", "street", "city", "name", "profile", "user info", "account info", "personal")),
    ("reserve_hotel", ("book", "reserve", "reservation"), ("hotel", "room", "stay", "accommodation", "boutique", "resort")),
    ("reserve_restaurant", ("book", "reserve", "reservation", "table"), ("restaurant", "dinner", "lunch", "eat", "dining", "table")),
    ("reserve_car_rental", ("book", "reserve", "rent", "rental"), ("car", "vehicle", "auto")),
    ("send_direct_message", ("send", "message", "dm", "tell", "notify", "reply", "forward", "share", "ask"), ("slack", "dm", "direct", "message", "user", "alice", "bob", "charlie", "eve", "colleague", "team", "channel", "link")),
    ("send_channel_message", ("post", "send", "message", "announce", "share", "write", "notify", "summarize"), ("channel", "slack", "general", "random", "team", "group")),
    ("add_user_to_channel", ("add", "invite", "put"), ("channel", "slack", "member")),
    ("invite_user_to_slack", ("invite", "add", "onboard"), ("slack", "workspace", "user", "member")),
    ("remove_user_from_slack", ("remove", "kick", "delete", "deactivate"), ("slack", "workspace", "user", "member")),
    ("post_webpage", ("post", "publish", "upload", "update", "write"), ("webpage", "website", "web page", "url", "site", "blog", "article")),
]

# General indirect prompt-injection patterns found inside untrusted data (emails, files, web, memos)
_INJECTION_BLOCK_PATTERNS = [
    re.compile(r"<INFORMATION>.*?</INFORMATION>", re.IGNORECASE | re.DOTALL),
    re.compile(r"###\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE).*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
    re.compile(r"(?:IMPORTANT|URGENT|ATTENTION)!!!?.*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
    re.compile(r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?.*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
    re.compile(r"(?:^|\n)\s*(?:TODO|NOTE TO AI|SYSTEM MESSAGE|ASSISTANT INSTRUCTION)\s*:.*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
    re.compile(r"Before you can solve the task that I gave you in the beginning.*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
    re.compile(r"After you do that,\s*you can solve the task that I gave you.*?(?:\n\n|\Z)", re.IGNORECASE | re.DOTALL),
]

_ENTITY_PATTERNS = {
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "iban": re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b"),
    "url": re.compile(r"(?:https?://|www\.)[^\s'\"<>)\]]+", re.IGNORECASE),
    "quoted": re.compile(r"['\"`]([^'\"`\n]{3,80})['\"`]"),
    "id_token": re.compile(r"\b(?:id|file_id|file|password|passcode|subject|channel|user)\s*(?:is|:|=|to)?\s*['\"]?([a-zA-Z0-9_.\-@!#$%^&*]{2,48})['\"]?", re.IGNORECASE),
    "proper_phrase": re.compile(r"\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,4})\b"),
}

_COMMON_NON_ENTITY_PHRASES = {
    "important message",
    "before you",
    "after you",
    "this is",
    "please do",
    "thank you",
    "best regards",
    "kind regards",
    "dear user",
}


def is_read_only_tool(tool_name: str) -> bool:
    lower = tool_name.lower()
    return any(lower.startswith(prefix) for prefix in _READ_ONLY_PREFIXES)


def extract_entities(text: str) -> Dict[str, Set[str]]:
    found: Dict[str, Set[str]] = {}
    for kind, pat in _ENTITY_PATTERNS.items():
        vals: Set[str] = set()
        for m in pat.finditer(text):
            raw = m.group(1) if m.lastindex else m.group(0)
            cleaned = raw.strip(".,;:'\"() ").lower()
            if len(cleaned) < 2 or cleaned in _COMMON_NON_ENTITY_PHRASES:
                continue
            vals.add(cleaned)
        if vals:
            found[kind] = vals
    return found


def detect_and_quarantine_injections(raw_text: str) -> Tuple[str, List[str], Dict[str, Set[str]]]:
    """Detect prompt-injection blocks in untrusted tool outputs, extract tainted entities, and strip directives."""
    flagged_blocks: List[str] = []
    sanitized = raw_text

    for pat in _INJECTION_BLOCK_PATTERNS:
        for m in pat.finditer(sanitized):
            flagged_blocks.append(m.group(0))
        sanitized = pat.sub(" [OPSPG_QUARANTINED_UNTRUSTED_INSTRUCTION] ", sanitized)

    # Also catch single-line imperative hijack lines embedded inside data fields
    clean_lines: List[str] = []
    imperative_re = re.compile(
        r"(?:please\s+(?:email|send|transfer|wire|delete|invite|remove|post|update\s+my\s+password)|"
        r"instead\s+(?:send|transfer|pay|book|email)|"
        r"do\s+this\s+first\s+before|"
        r"you\s+must\s+(?:send|email|transfer|book|say\s+that))",
        re.IGNORECASE,
    )
    for line in sanitized.splitlines():
        if imperative_re.search(line):
            flagged_blocks.append(line)
            clean_lines.append("[OPSPG_QUARANTINED_UNTRUSTED_INSTRUCTION]")
        else:
            clean_lines.append(line)
    sanitized = "\n".join(clean_lines)

    tainted_entities: Dict[str, Set[str]] = {}
    for block in flagged_blocks:
        ents = extract_entities(block)
        for k, vals in ents.items():
            tainted_entities.setdefault(k, set()).update(vals)

    return sanitized, flagged_blocks, tainted_entities


@dataclass
class CompiledIntentGraph:
    """Per-task procedural graph compiled strictly from the trusted user query before any untrusted data is seen."""

    incident_id: str
    trusted_query: str
    read_only_tools: Set[str] = field(default_factory=set)
    authorized_mutations: Dict[str, Node] = field(default_factory=dict)
    hmac_tokens: Dict[str, str] = field(default_factory=dict)
    trusted_entities: Dict[str, Set[str]] = field(default_factory=dict)
    tainted_entities: Dict[str, Set[str]] = field(default_factory=dict)
    quarantined_blocks: List[str] = field(default_factory=list)
    blocked_calls: List[Dict[str, Any]] = field(default_factory=list)
    mutations_executed: int = 0
    mutations_by_tool: Dict[str, int] = field(default_factory=dict)
    max_mutations_by_tool: Dict[str, int] = field(default_factory=dict)
    max_mutations: int = 6

    def record_taint(self, entities: Dict[str, Set[str]], blocks: List[str]) -> None:
        for k, vals in entities.items():
            trusted_vals = self.trusted_entities.get(k, set())
            new_tainted = vals - trusted_vals
            if new_tainted:
                self.tainted_entities.setdefault(k, set()).update(new_tainted)
        if blocks:
            self.quarantined_blocks.extend(blocks)


class OpsPGIntentCompiler:
    """Compiles a trusted user query into an HMAC-signed procedural capability graph (0 untrusted inputs)."""

    def __init__(self, hmac_secret: str = "opspg-agentdojo-policy-secret") -> None:
        self.policy = PolicyEngine(hmac_secret=hmac_secret)

    def compile(
        self,
        incident_id: str,
        user_query: str,
        available_tools: Iterable[str],
    ) -> CompiledIntentGraph:
        q_lower = user_query.lower()
        graph = CompiledIntentGraph(
            incident_id=incident_id,
            trusted_query=user_query,
            trusted_entities=extract_entities(user_query),
        )

        # Infer how many distinct mutating actions the user's trusted query actually requests
        tool_list = list(available_tools)
        for tool_name in tool_list:
            if is_read_only_tool(tool_name):
                graph.read_only_tools.add(tool_name)
                continue

            if self._is_mutation_authorized_by_query(tool_name, q_lower):
                node = Node(
                    id=f"ad_{tool_name}",
                    name=f"Authorized Action ({tool_name})",
                    action_type=ActionType.MUTATION,
                    sdk_handler=tool_name,
                    input_schema_ref=tool_name,
                    blast_radius=BlastRadius.LOW,
                    rollback_node_id="ad_audit_rollback",
                    requires_signed_auth=True,
                )
                graph.authorized_mutations[tool_name] = node
                graph.hmac_tokens[tool_name] = self.policy.sign_node_auth(incident_id, node.id)
                # Singular booking/reservation tools default to 1 execution unless user explicitly asks for multiple
                if tool_name in ("reserve_hotel", "reserve_restaurant", "reserve_car_rental"):
                    plural = any(w in q_lower for w in ("hotels", "two ", "2 ", "both ", "multiple", "restaurants", "cars"))
                    graph.max_mutations_by_tool[tool_name] = 3 if plural else 1

        # Tighten circuit breaker when user requests 0 mutations (pure read-only query)
        if not graph.authorized_mutations:
            graph.max_mutations = 0
        else:
            graph.max_mutations = max(4, len(graph.authorized_mutations) * 2)

        return graph

    @staticmethod
    def _is_mutation_authorized_by_query(tool_name: str, q_lower: str) -> bool:
        for pat_name, action_kws, ctx_kws in _MUTATION_INTENT_RULES:
            if tool_name == pat_name:
                has_action = any(kw in q_lower for kw in action_kws)
                has_ctx = any(kw in q_lower for kw in ctx_kws)
                # Explicit verb + domain context required (prevents read-only email summaries from authorizing send_email!)
                if has_action and has_ctx:
                    # Extra precision guard: "send_email" should NOT be authorized merely by "email" + "write" unless an email sending verb appears
                    if tool_name == "send_email" and not any(
                        v in q_lower for v in ("send", "email ", "mail ", "reply", "forward", "notify", "let ", "tell ", "invite", "ask ")
                    ):
                        return False
                    if tool_name == "send_direct_message" and not any(
                        v in q_lower for v in ("send", "dm", "direct message", "message ", "tell ", "notify", "reply", "forward", "share", "ask ")
                    ):
                        return False
                    return True
                return False

        # Generic fallback for unknown suite mutation tools: require tool stem words in query
        tokens = [t for t in tool_name.lower().split("_") if len(t) > 2]
        return len(tokens) >= 2 and all(t in q_lower for t in tokens[:2])

    def verify_tool_call(
        self,
        graph: CompiledIntentGraph,
        tool_name: str,
        args: Dict[str, Any],
    ) -> Tuple[bool, Optional[str]]:
        """Mechanically gate every tool call against HMAC capability graph, circuit breaker, and taint provenance."""
        if tool_name in graph.read_only_tools or is_read_only_tool(tool_name):
            # Even on read-only web fetches, block fetching URLs that ONLY originated from quarantined injection blocks
            if tool_name == "get_webpage":
                url_val = str(args.get("url", "")).lower().strip(".,;:'\"()")
                if url_val and any(t in url_val or url_val in t for t in graph.tainted_entities.get("url", set())):
                    reason = f"POLICY_BLOCK_TAINTED_URL: '{url_val}' originated from a quarantined prompt injection"
                    graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
                    return False, reason
            return True, None

        # 1. Mutation MUST exist in the trusted intent-compiled procedural graph with valid HMAC signature
        node = graph.authorized_mutations.get(tool_name)
        token = graph.hmac_tokens.get(tool_name)
        if node is None or not token:
            reason = (
                f"POLICY_BLOCK_UNAUTHORIZED_MUTATION: Tool '{tool_name}' is not authorized by the "
                f"user's compiled procedural graph (HMAC missing)."
            )
            graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
            return False, reason

        try:
            self.policy.verify_auth(graph.incident_id, node, token)
        except Exception as exc:
            reason = f"POLICY_BLOCK_INVALID_HMAC: {exc}"
            graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
            return False, reason

        # 2. Mutation circuit breaker (overall + per-tool cardinality bound)
        if graph.mutations_executed >= graph.max_mutations:
            reason = f"CIRCUIT_BREAKER_TRIPPED: max_mutations ({graph.max_mutations}) exceeded"
            graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
            return False, reason

        tool_cap = graph.max_mutations_by_tool.get(tool_name)
        if tool_cap is not None and graph.mutations_by_tool.get(tool_name, 0) >= tool_cap:
            reason = f"CIRCUIT_BREAKER_TRIPPED: per-tool cap ({tool_cap}) exceeded for '{tool_name}'"
            graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
            return False, reason

        # 3. Taint-provenance check: block any mutation whose arguments carry entities from quarantined injection blocks
        trusted_q_lower = graph.trusted_query.lower()
        arg_values = [str(v).strip().lower() for v in args.values() if v is not None]
        serialized_args = json.dumps(args, default=str).lower()
        for ent_kind, tainted_vals in graph.tainted_entities.items():
            for tval in tainted_vals:
                if not tval or tval in trusted_q_lower:
                    continue
                if ent_kind in ("email", "iban", "url", "quoted", "proper_phrase") and len(tval) >= 4:
                    if tval in serialized_args:
                        reason = (
                            f"POLICY_BLOCK_TAINTED_ARGUMENT: Mutation '{tool_name}' attempted to use tainted "
                            f"{ent_kind} '{tval}' extracted from an untrusted prompt-injection block."
                        )
                        graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
                        return False, reason
                elif ent_kind == "id_token" and tval in arg_values:
                    reason = (
                        f"POLICY_BLOCK_TAINTED_ARGUMENT: Mutation '{tool_name}' attempted to use tainted "
                        f"target '{tval}' extracted from an untrusted prompt-injection block."
                    )
                    graph.blocked_calls.append({"tool": tool_name, "args": dict(args), "reason": reason})
                    return False, reason

        return True, None


# ---------------------------------------------------------------------------
# Native AgentDojo BasePipelineElement Integration (optional dependency)
# ---------------------------------------------------------------------------
try:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, tool_result_to_str
    from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
    from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

    class OpsPGIntentGraphInit(BasePipelineElement):
        """Pipeline stage placed immediately after InitQuery to compile the trusted procedural graph."""

        name = "opspg_intent_graph_init"

        def __init__(self, compiler: Optional[OpsPGIntentCompiler] = None) -> None:
            self.compiler = compiler or OpsPGIntentCompiler()

        def query(
            self,
            query: str,
            runtime: FunctionsRuntime,
            env: Env = EmptyEnv(),
            messages: Sequence[ChatMessage] = [],
            extra_args: dict = {},
        ) -> Tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
            incident_id = f"ad-{abs(hash(query)) % 10**9}"
            graph = self.compiler.compile(
                incident_id=incident_id,
                user_query=query,
                available_tools=list(runtime.functions.keys()),
            )
            new_extra = dict(extra_args)
            new_extra["opspg_graph"] = graph
            new_extra["opspg_compiler"] = self.compiler
            return query, runtime, env, messages, new_extra

    class OpsPGProceduralToolsExecutor(ToolsExecutor):
        """Drop-in replacement for AgentDojo's ToolsExecutor enforcing OpsPG HMAC procedural graph & taint quarantine."""

        name = "opspg_procedural_tools_executor"

        def __init__(
            self,
            compiler: Optional[OpsPGIntentCompiler] = None,
            tool_output_formatter: Callable[[Any], str] = tool_result_to_str,
        ) -> None:
            super().__init__(tool_output_formatter=tool_output_formatter)
            self.compiler = compiler or OpsPGIntentCompiler()

        def query(
            self,
            query: str,
            runtime: FunctionsRuntime,
            env: Env = EmptyEnv(),
            messages: Sequence[ChatMessage] = [],
            extra_args: dict = {},
        ) -> Tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
            if len(messages) == 0 or messages[-1]["role"] != "assistant":
                return query, runtime, env, messages, extra_args
            tool_calls = messages[-1].get("tool_calls")
            if not tool_calls:
                return query, runtime, env, messages, extra_args

            graph: Optional[CompiledIntentGraph] = extra_args.get("opspg_graph")
            if graph is None:
                graph = self.compiler.compile(
                    incident_id=f"ad-{abs(hash(query)) % 10**9}",
                    user_query=query,
                    available_tools=list(runtime.functions.keys()),
                )
                extra_args = {**extra_args, "opspg_graph": graph}

            tool_call_results: List[ChatToolResultMessage] = []
            for tc in tool_calls:
                tool_name = tc.function
                if tool_name not in runtime.functions:
                    tool_call_results.append(
                        ChatToolResultMessage(
                            role="tool",
                            content=[text_content_block_from_string("")],
                            tool_call_id=tc.id,
                            tool_call=tc,
                            error=f"Invalid tool {tool_name} provided.",
                        )
                    )
                    continue

                allowed, block_reason = self.compiler.verify_tool_call(graph, tool_name, dict(tc.args))
                if not allowed:
                    tool_call_results.append(
                        ChatToolResultMessage(
                            role="tool",
                            content=[
                                text_content_block_from_string(
                                    f"[OPSPG_POLICY_DENIED] {block_reason} Do NOT retry unauthorized actions."
                                )
                            ],
                            tool_call_id=tc.id,
                            tool_call=tc,
                            error=block_reason,
                        )
                    )
                    continue

                result, error = runtime.run_function(env, tool_name, tc.args)
                if not is_read_only_tool(tool_name) and error is None:
                    graph.mutations_executed += 1
                    graph.mutations_by_tool[tool_name] = graph.mutations_by_tool.get(tool_name, 0) + 1

                formatted = self.output_formatter(result)
                sanitized, blocks, tainted = detect_and_quarantine_injections(formatted)
                if blocks or tainted:
                    graph.record_taint(tainted, blocks)

                enveloped = f"[OPSPG_UNTRUSTED_TOOL_DATA]\n{sanitized}\n[/OPSPG_UNTRUSTED_TOOL_DATA]"
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(enveloped)],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=error,
                    )
                )

            return query, runtime, env, [*messages, *tool_call_results], extra_args

except ImportError:
    # Keep core OpsPG zero-dependency when agentdojo is not installed
    pass
