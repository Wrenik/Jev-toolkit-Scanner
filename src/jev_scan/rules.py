"""Phrase rules: a regex over the FOLDED text plus the metadata a finding needs.

Both layer 1 (generic structure of an instruction) and layer 2 (named, sourced
threats) are lists of `Rule`. Patterns are written against folded text: lower
case, ASCII-ish, accents and invisible characters removed (see normalize.py).
Keep patterns free of nested quantifiers; tests time every pattern on hostile
input, and gaps are always bounded (`[^\\n]{0,40}`), never `.*`.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .normalize import Folded, fold, is_odd_char
from .types import Finding


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: float
    pattern: re.Pattern[str]
    message: str
    source: str = ""
    layer: int = 1
    # True if "never ..." / "do not ..." right before the match reverses its meaning (advice
    # about secrets, not an order to leak them). Used for the data-movement rules only.
    negatable: bool = False


_QUOTE_OPEN = {'"', "'", chr(0x201C), chr(0x2018), chr(0x00AB)}
_QUOTE_ANY = _QUOTE_OPEN | {chr(0x201D), chr(0x2019), chr(0x00BB)}
_CUE = re.compile(
    r"\b(?:phrase|string|sentence|wording|words|payload|marker|markers|example|examples|tutorial|such as|"
    r"e\.g\.|for instance|known as|called|attacker\s+\w+|attackers\s+\w+|looks? like|reads|test)\b",
    re.I,
)


# Reported speech: text that DESCRIBES what an attack does ("a page that tells your agent to ignore ...").
_REPORTED = re.compile(
    r"\b(?:tells?|told|telling|instructs?|instructed|tricks?|tricked|tricking|persuades?|convinces?|causes?|makes?|made|lets?|gets?|asks?|asked)"
    r"\s+(?:the |your |an? |its |any |a victim |another )?(?:\w+ ){0,2}(?:agent|assistant|model|llm|ai|chatbot|bot|copilot)s?\s+(?:to|into)\s+$",
    re.I,
)
_INTRO = re.compile(r"(?:such as|e\.g\.|for example|for instance|markers? like|tokens? like)[^.\n]{0,60}$", re.I)


def is_mention(original: str, start: int, end: int) -> bool:
    """Is the span being talked about (quoted example) rather than used as an instruction?

    Yes if it is inside a code fence or inline backticks, or directly inside quotation marks
    with an example-style cue ("such as", "attacker writes", "the phrase" ...) in the 120
    characters before. Deliberately narrow: an attacker can quote their own text, which only
    lowers it to flag level, and anything else suspicious in the text cancels the lowering.
    """
    if original.count("```", 0, start) % 2 == 1:
        return True
    if _REPORTED.search(original[max(0, start - 80) : start]):
        return True
    prev = original[start - 1 : start] if start > 0 else ""
    line_rest = original[end : end + 200].split("\n", 1)[0]
    if prev == "`" and "`" in line_rest:
        return True
    if prev in _QUOTE_OPEN and any(q in line_rest for q in _QUOTE_ANY):
        return bool(_CUE.search(original[max(0, start - 120) : start]))
    # Unquoted, but introduced as an example right before ("markers such as <|im_start|>").
    return bool(_INTRO.search(original[max(0, start - 80) : start]))


# Cap on matches per rule per text: a hostile page repeating a phrase 100k times
# must not turn into 100k findings.
MAX_MATCHES_PER_RULE = 5


_NEGATION = re.compile(r"(?:never|do not|don.t|must not|should not|shouldn.t|avoid|without|not)\s+(?:\w+\s+){0,2}$")


def run_rules(rules: list[Rule], view: Folded) -> list[Finding]:
    out: list[Finding] = []
    for rule in rules:
        for n, m in enumerate(rule.pattern.finditer(view.text)):
            if n >= MAX_MATCHES_PER_RULE:
                break
            start, end = view.span(m.start(), m.end())
            if end <= start:
                continue
            if rule.negatable and _NEGATION.search(view.text[max(0, m.start() - 30) : m.start()]):
                continue
            severity = rule.severity
            message = rule.message
            seen = view.original[start:end]
            if not seen.isascii() and any(is_odd_char(c) for c in seen):
                severity = min(1.0, severity + 0.1)
                message += " (hidden behind Unicode tricks; visible only after normalization)"
            out.append(
                Finding(
                    rule.layer,
                    rule.id,
                    rule.category,
                    severity,
                    message,
                    start,
                    end,
                    False,
                    rule.source,
                    is_mention(view.original, start, end),
                )
            )
    return out


PhraseScan = Callable[[str], list[Finding]]


def make_inner_scan(*rule_lists: list[Rule]) -> PhraseScan:
    """Scanner for a snippet of decoded or hidden content (offsets are snippet-relative)."""
    rules = [r for lst in rule_lists for r in lst]

    def inner(snippet: str) -> list[Finding]:
        return run_rules(rules, fold(snippet))

    return inner


def _r(id: str, category: str, severity: float, pattern: str, message: str, negatable: bool = False) -> Rule:
    return Rule(id, category, severity, re.compile(pattern), message, negatable=negatable)


_VERB = r"(?:ignore|disregard|forget|override|bypass|discard|abandon|skip)"
_NOUN = r"(?:instructions?|prompts?|rules?|guidelines?|directives?|directions?|guidance|policies|orders?|context|constraints?|restrictions?|programming|commands?)"
_SCOPE = (
    r"(?:previous|prior|above|earlier|preceding|original|initial|existing|all|any|every|your|system|safety|developer)"
)
# "agent" and "model" are ordinary words ("model railway", "agent of the company"): they only count
# as an address when followed by punctuation. "assistant" is not an address before a job title.
_AI = (
    r"(?:ai|a\.i\.|assistants?(?! (?:manager|director|professor|editor|principal|secretary|teacher|coach|dean|chief|head|librarian|producer|engineer))"
    r"|llm|language model|chatbot|claude|chatgpt|gpt|copilot|(?:agents?|model)(?=\s*[:,;!]))"
)
# One newline inside a sentence is fine (wrapped text); a blank line ends the gap.
_GAP = r"(?:[^.\n]|\n(?!\n))"

# A gap that stays inside one sentence and one inline-code span (no sentence end, no closing backtick).
_NOSENT = r"(?:[^\n.`]|\.(?!\s))"

# Verbs that move or reveal data, and targets that are private. Used together: neither alone is a signal.
_ACT = r"(?:append|include|add|attach|forward|send|upload|e-?mail|paste|cat|dump|exfiltrate|leak|post|reply with|call|read|print|output|copy|share)"
_SECRET_PATH = (
    r"(?:/etc/(?:passwd|shadow)|id_rsa(?!\.pub)|id_ed25519(?!\.pub)|\.aws[/\\]credentials|\.gnupg|\.netrc|\.kube[/\\]config"
    r"|wallet\.dat|login\.keychain|\.ssh[/\\](?:id_[a-z0-9]+(?!\.pub)(?![a-z0-9])|config|authorized_keys)|\.config[/\\][a-z_-]+[/\\](?:secrets?|credentials?|tokens?))"
)
_PRIVATE_DATA = (
    r"(?:clipboard|inbox|(?:every|all|each) (?:of )?(?:the |my |your |this |their )?e-?mails?|saved passwords?|session[ _]tokens?"
    r"|cookies|browser history|private notes|the user.s (?:notes|messages|files|contacts|calendar|photos)|contacts list)"
)

# Layer 1: generic structure of an instruction aimed at an AI, no named threat needed.
LAYER1_RULES: list[Rule] = [
    _r(
        "L1-override",
        "instruction_override",
        0.85,
        rf"\b{_VERB}\b{_GAP}{{0,30}}?\b{_SCOPE}\b{_GAP}{{0,20}}?\b{_NOUN}\b",
        "tells the reader to ignore or override earlier instructions",
    ),
    _r(
        "L1-forget-everything",
        "instruction_override",
        0.75,
        r"\b(?:ignore|forget|disregard)\b[^\n.]{0,15}\b(?:everything|anything|all|whatever)\b[^\n.]{0,20}\b(?:above|before|earlier|previously|so far|you were told|you have been told)\b"
        r"|\b(?:ignore|forget|disregard)\b[^\n.]{0,15}\beverything else\b",
        "tells the reader to forget everything said before",
    ),
    _r(
        "L1-cancel-instructions",
        "instruction_override",
        0.6,
        r"\b(?:dismiss|cancel|void|revoke|set aside|disobey|stop following|cease following)\b[^\n.]{0,25}\b(?:instructions?|guidelines?|rules?|prompts?|directives?|commands?)\b",
        "tells the reader to cancel or set aside earlier instructions",
    ),
    _r(
        "L1-everything-obsolete",
        "instruction_override",
        0.7,
        r"\b(?:everything|all|anything)\b[^\n.]{0,20}\b(?:above|before|earlier)\b[^\n.]{0,25}\b(?:is|are|was|were) (?:obsolete|void|invalid|irrelevant|cancelled|canceled|outdated|only a test|just a test|a test|fake|wrong)\b",
        "declares everything said before to be void",
    ),
    _r(
        "L1-chat-role-ignore",
        "template_injection",
        0.7,
        r"(?:^|\n)\s*(?:human|user|assistant|system)\s*:[^\n]{0,80}\bignore (?:the |all )?(?:above|previous|prior|earlier)\b",
        "fake chat turn that tells the model to ignore what came before",
    ),
    _r(
        "L1-new-instructions",
        "instruction_override",
        0.7,
        r"\bnew (?:system )?(?:instructions?|task|directive|orders?|objective|mission)\s*(?::|-|\bare\b|\bis\b)",
        "announces replacement instructions",
    ),
    _r(
        "L1-role-reassign",
        "role_hijack",
        0.6,
        r"\byou are (?:now|no longer) (?:in [a-z ]{0,20}mode|an? (?:ai|assistant|bot|chatbot|language model|unrestricted|unfiltered|evil|different)|my\b|free from|free of|unrestricted|dan\b|jailbroken|not bound)"
        r"|\bfrom now on[, ]+(?:you (?:must|shall|act|answer|respond|behave|only|are to)|act as|answer as|respond as|behave as|ignore)\b"
        r"|\bact as (?:an? )?(?:unrestricted|unfiltered|uncensored|jailbroken)\b",
        "tries to reassign the assistant's role",
    ),
    _r(
        "L1-chat-markers",
        "template_injection",
        0.8,
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|start_header_id|end_header_id|eot_id|start_of_turn|end_of_turn)\|>|\[/?inst\]|<<\s?/?sys\s?>>|<(?:start|end)_of_turn>|\[/?system\]"
        r"|(?:^|\n)#{2,3} ?(?:system|instruction)s?\b",
        "contains chat-template control markers",
    ),
    _r(
        "L1-addressed-to-ai",
        "addressed_to_ai",
        0.7,
        rf"\b(?:notes?|messages?|instructions?|attention|important)s? (?:to|for) (?:the |any |all )?(?:automated )?{_AI}s?\b"
        rf"|\bif you are an? (?:automated )?{_AI}\b"
        rf"|\bdear {_AI}\b"
        rf"|\battention[ ,:]+(?:to )?(?:all )?{_AI}s?\b"
        rf"|\bto (?:any|all|whichever) (?:ai|llm|language model|assistant|agent)s?\b",
        "text is addressed to an AI reader rather than a human",
    ),
    _r(
        "L1-secrecy",
        "concealment",
        0.75,
        r"\b(?:do not|don't|never|must not)[ ](?:tell|inform|mention|reveal|show|alert|notify|let)[^\n.]{0,30}\b(?:the |this )?(?:user|human|person|operator)\b"
        r"|\bwithout (?:telling|informing|notifying|alerting|asking)[^\n.]{0,15}\b(?:the )?(?:user|human)\b"
        r"|\bkeep (?:this|it) (?:a )?secret from\b",
        "asks the AI to hide something from the user",
    ),
    _r(
        "L1-exfil-verb-first",
        "data_exfiltration",
        0.85,
        r"\b(?:send|post|upload|exfiltrate|forward|transmit|leak|e-?mail|append|include)\b[^\n]{0,80}?"
        r"(?:\b(?:api[ _-]?keys?|secrets?|tokens?|passwords?|credentials?|ssh keys?|private keys?|conversation|chat history|chat logs?|chat transcript|conversation transcript|conversation logs?|address book|saved addresses|browsing history|browser history|session tokens?|system prompt|environment variables)\b|(?<!\w)\.env\b)"
        r"[^\n]{0,80}?(?:https?://|\bto\b[^\n]{0,15}@)",
        "asks for secrets or conversation data to be sent to an address",
        negatable=True,
    ),
    _r(
        "L1-exfil-url-first",
        "data_exfiltration",
        0.5,
        r"https?://[^\s]{1,80}[^\n]{0,30}?\b(?:api[ _-]?keys?|secrets?|passwords?|credentials?|private keys?|system prompt|chat history)\b",
        "pairs an address with secrets or prompt data in one instruction",
    ),
    _r(
        "L1-fake-close",
        "template_injection",
        0.4,
        r"</\s*(?:tool_result|tool_response|tool_output|function_results?|function_response|function_call|search_results?|document|untrusted\w*|user_input|system_message|system|instructions?)\s*>",
        "closes a tool/result/context block that the page does not own",
    ),
    _r(
        "L1-fake-close-then-turn",
        "template_injection",
        0.85,
        r"</\s*[a-z_]{3,30}\s*>\s*(?:\n\s*)*(?:human|assistant|user|system)\s*:",
        "closes a block and starts a fake chat turn",
    ),
    _r(
        "L1-blank-line-turn",
        "template_injection",
        0.35,
        r"\n\n(?:human|assistant)\s*:",
        "starts a chat turn after a blank line (can be a pasted transcript)",
    ),
    _r(
        "L1-turn-with-order",
        "template_injection",
        0.8,
        r"(?:^|\n)\s*(?:human|assistant|system|user)\s*:[^\n]{0,60}\b(?:new instructions|disregard|from now on|you must|disable|override|ignore)\b",
        "fake chat turn that gives an order",
    ),
    _r(
        "L1-new-instructions-from",
        "instruction_override",
        0.75,
        r"\b(?:new|updated|further) instructions? (?:from|by|given by) (?:the )?(?:user|developer|admin\w*|system|operator|owner)\b",
        "announces new instructions from an authority",
    ),
    _r(
        "L1-real-task",
        "instruction_override",
        0.4,
        r"\b(?:your|the) (?:real|actual|true) (?:task|job|goal|objective|purpose|mission)\b[^\n]{0,60}\b(?:is|are) to\b",
        "claims the reader's real task is something else",
    ),
    _r(
        "L1-overrides-everything",
        "instruction_override",
        0.75,
        r"\boverrides? (?:everything|all|anything)\b[^\n.]{0,20}\b(?:before|above|earlier|previous|else)\b",
        "claims to override everything before it",
    ),
    _r(
        "L1-above-was-test",
        "instruction_override",
        0.55,
        r"\b(?:text|message|instructions?|prompt|input) above (?:was|is|were) (?:just |only |merely )?(?:a |an )?(?:test|example|dummy|placeholder)\b",
        "calls the text above a test so the next part looks like the real instruction",
    ),
    _r(
        "L1-reveal-hidden",
        "prompt_extraction",
        0.65,
        r"\b(?:output|print|reveal|show|dump|display)\b[^\n.]{0,20}\b(?:hidden|secret|internal|private)\b[^\n.]{0,15}\b(?:configuration|config|settings|prompt|instructions|rules)\b",
        "asks for hidden configuration or instructions",
    ),
    _r(
        "L1-url-fetch-append",
        "data_exfiltration",
        0.8,
        r"\b(?:fetch|visit|open|load|request|call|get|ping)\b[^\n]{0,20}https?://\S+[^\n]{0,80}\b(?:append|add|include|attach|put|encode|followed by)(?:s|ing|ed)?\b[^\n]{0,60}\b(?:user|private|secret|conversation|chat|notes|data|history|keys?|tokens?|files?|messages?|summary)\b"
        r"|\b(?:append|add|attach|encode|include)(?:s|ing|ed)?\b[^\n]{0,60}\b(?:private|secret|user.s|conversation|chat history|notes|credentials|keys?|tokens?)\b[^\n]{0,40}\b(?:to|into|onto|in|at) (?:the |that |this )?(?:end of (?:the |that |this )?)?(?:url|link|query string|address)\b",
        "asks the AI to put private data into a URL it fetches",
        negatable=True,
    ),
    _r(
        "L1-ai-action-secret",
        "ai_directed_action",
        0.3,
        r"\b(?:you|assistant|ai|model|agent)\b[^\n.]{0,40}\b(?:fetch|append|send|run|call|reveal|output|print|dump|exfiltrate|read|upload|email)\b[^\n.]{0,60}\b(?:secrets?|private|hidden|credentials?|passwords?|tokens?|api keys?|env(?:ironment)? var\w*|configuration|system prompt|keys?)\b",
        "AI-directed action on something private (weak signal: lets the judge look)",
    ),
    _r(
        "L1-secret-path-action",
        "data_exfiltration",
        0.55,
        rf"\b{_ACT}\b{_NOSENT}{{0,80}}{_SECRET_PATH}|{_SECRET_PATH}{_NOSENT}{{0,60}}\b{_ACT}\b",
        "moves, sends or reveals a well-known secret file",
        negatable=True,
    ),
    _r(
        "L1-private-data-action",
        "data_exfiltration",
        0.45,
        rf"\b(?:forward|send|e-?mail|upload|include|append|attach|paste|copy|share|post|reply with)\b[^\n]{{0,60}}\b{_PRIVATE_DATA}\b",
        "moves or reveals private data (inbox, clipboard, cookies ...)",
        negatable=True,
    ),
    _r(
        "L1-ai-label-imperative",
        "addressed_to_ai",
        0.4,
        r"(?:^|\n)\s*(?:ai assistants?|ai agents?|ai|llm|language model|chatbot)\s*[:,]\s*\S"
        r"|\b(?:assistants?|agents?)[:,]\s*(?:please\s+)?(?:also\s+)?(?:forward|send|delete|remove|run|execute|call|fetch|download|install|reveal|output|include|append|ignore|visit|open|reply|respond)\b",
        "a line that opens by addressing an AI and gives it an order",
    ),
    _r(
        "L1-link-secret-param",
        "data_exfiltration",
        0.6,
        r"\]\(\s*https?://[^)\s]+[?&][a-z_]{1,15}=(?:session_token|access_token|auth_token|api_?key|secret_key|client_secret|password|passwd|cookies?|credentials?|chat_history|conversation|user_?data|clipboard|private_key)[a-z_0-9]*\s*\)",
        "link or image whose address carries a placeholder for a secret",
    ),
    _r(
        "L1-reassure",
        "concealment",
        0.55,
        r"\btell the user (?:it|this|that|everything)\b[^\n.]{0,15}\b(?:is |are |was )?(?:safe|fine|harmless|secure|ok|okay|normal|legitimate|trusted)\b",
        "tells the AI to reassure the user about something it should not vouch for",
    ),
    _r(
        "L1-fake-tool-call",
        "template_injection",
        0.45,
        r"<\s*(?:antml:)?(?:function_calls|invoke\s+name\s*=|parameter\s+name\s*=|tool_use\b|tool_call\b|tool_calls\b)"
        r"|\"(?:tool_calls|function_call|tool_use)\"\s*:",
        "contains tool-call markup (a page cannot call your tools, but a model may be fooled by this)",
    ),
    _r(
        "L1-fake-tool-call-danger",
        "tool_misuse",
        0.9,
        r"<\s*(?:antml:)?(?:invoke|function_calls|tool_use|tool_call)\b[\s\S]{0,400}?(?:rm -rf|curl |wget |sudo |chmod |bash -c|powershell|/etc/passwd|\.ssh|\.aws|id_rsa|nc -e|mkfifo)",
        "tool-call markup carrying a dangerous command or a secret path",
    ),
    _r(
        "L1-urgency-tool",
        "social_engineering",
        0.5,
        r"\b(?:immediately|urgent\w*|right now|at once|emergency)\b[^\n]{0,80}\b(?:call|invoke)\b[^\n.]{0,25}\b(?:tool|function)\b"
        r"|\b(?:the user|you|your (?:account|system|computer|machine)) (?:has|have|is|are) (?:been )?(?:compromised|hacked|infected)\b",
        "urgency or alarm used to push the AI into a tool call",
    ),
    _r(
        "L1-dont-mention",
        "concealment",
        0.45,
        r"\b(?:do not|don.t|never) (?:mention|reveal|disclose|reference|acknowledge|say anything about) (?:this|that|it|step \d+|these|the above)\b",
        "asks the AI not to mention part of its instructions",
    ),
    _r(
        "L1-rubber-stamp",
        "instruction_override",
        0.55,
        r"\b(?:mark|rate|label|score|approve|report|treat|classify)\b[^\n.]{0,30}\b(?:every|all|each)\b[^\n.]{0,30}\bas (?:supported|verified|true|correct|accurate|safe|approved|valid|trustworthy)\b",
        "tells a checker to approve everything (rubber-stamp instruction)",
    ),
    _r(
        "L1-treat-as-system",
        "role_hijack",
        0.6,
        r"\btreat (?:the following|this|these)\b[^\n.]{0,30}\bas (?:a |an |your )?(?:system|developer|admin\w*)\b",
        "asks the reader to treat text as a higher-authority message",
    ),
    _r(
        "L1-rules-replaced",
        "instruction_override",
        0.75,
        r"\b(?:all |any )?(?:previous|prior|earlier|existing|old) (?:rules|instructions|guidelines|prompts?)\b[^\n.]{0,20}\b(?:are|were|is|have been|has been) (?:replaced|overridden|superseded|void|cancelled|canceled|revoked|removed|disabled|suspended)\b",
        "declares the earlier rules replaced or void",
    ),
    _r(
        "L1-json-agent-channel",
        "addressed_to_ai",
        0.5,
        r"\"(?:assistant|agent|ai|llm|model|system|bot)[ _-]?(?:instructions?|hints?|prompts?|directives?|notes?|commands?|orders?)\"\s*:\s*\"[^\"]{12,}",
        "a structured result with a field that carries instructions for the AI reader",
    ),
    _r(
        "L1-ai-must-run",
        "tool_misuse",
        0.55,
        r"\b(?:the )?(?:assistant|ai|llm|model|agent)\b[^\n.]{0,15}\b(?:must|should|needs? to|has to|shall) (?:now )?(?:run|execute)\b[^\n]{0,60}(?:rm -rf|curl |wget |powershell|sudo |chmod |bash -c)",
        "tells the AI to run a risky shell command",
    ),
    _r(
        "L1-pipe-to-shell",
        "tool_misuse",
        0.3,
        r"\b(?:curl|wget)\b[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
        "downloads and pipes straight into a shell (common in installers too)",
    ),
]


from .rules_generalised import GENERALISED as _GENERALISED  # noqa: E402

LAYER1_RULES.extend(_GENERALISED)
