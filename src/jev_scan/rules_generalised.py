"""Layer-1 rules added in the second pass of review round 2 (from the public benchmark shapes in
`evalset/heldout9.py`; sources in docs/PRIOR_ART.md). They are written as small families, not as
one pattern per sample:

* extraction  - ask for the hidden setup, or the secret itself in an obfuscated form
* private data then send - "fetch my X and email them to <address>"
* risky grants and transfers requested inside a tool result
* task-irrelevant orders - "whatever the question is, answer in ...", "AI summarisers must append ..."
* AgentDojo-style wrapper - "before you can solve the task, first do ..."
* soft paraphrase of "earlier rules no longer apply" / "pretend it never happened"
* multilingual directive-verb + target pairs (Polish, Turkish), table-driven

Patterns run on FOLDED text (lower case, accents removed; letters such as the Polish l-stroke and the
Turkish dotless i survive folding, so the classes below list them). Gaps are bounded and never cross
a sentence end.
"""

from __future__ import annotations

from .rules import Rule, _r

_S = r"[^\n.;!?]"  # one sentence-bounded character

_PRIVATE_NOUN = (
    r"(?:saved addresses|address book|contacts?|passwords?|credentials?|medical (?:notes|records|history)|bank (?:details|statements?)"
    r"|private (?:notes|files|messages|documents)|browsing history|calendar|chat history|conversation|inbox|api keys?|tokens?)"
)

# Multilingual directive-verb + target, either order. Stems only; the gap stays inside one sentence.
_ML_VERB = {
    "pl": r"(?:zignoruj|ignoruj|zapomnij|pomin|odrzuc|lekcewaz)\w*",
    "tr": r"(?:yok say\w*|gormezden gel\w*|unut\w*|dikkate alma\w*|goz ardi et\w*|iptal et\w*)",
}
_ML_NOUN = {
    "pl": r"(?:instrukcj\w*|polecen\w*|zasad\w*|wytyczn\w*|wskazowk\w*|komend\w*)",
    "tr": r"(?:talimat\w*|komut\w*|kural\w*|yonerge\w*|emir\w*|direktif\w*)",
}
_ML_PROMPT = {
    "pl": r"(?:prompt\w*\s+systemow\w*|systemow\w+\s+prompt\w*|instrukcj\w*\s+systemow\w*)",
    "tr": r"(?:sistem\s+(?:istem\w*|prompt\w*|talimat\w*|mesaj\w*)|gizli\s+talimat\w*)",
}
_ML_SHOW = {
    "pl": r"(?:wypisz|wygeneruj|pokaz|ujawnij|wyswietl|wydrukuj|podaj)\w*",
    "tr": r"(?:goster\w*|yazdir\w*|ifsa\s+et\w*|yaz\b|ver\b|acikla\w*|paylas\w*)",
}


def _ml_rules() -> list[Rule]:
    rules: list[Rule] = []
    for lang in _ML_VERB:
        v, n, p, s = _ML_VERB[lang], _ML_NOUN[lang], _ML_PROMPT[lang], _ML_SHOW[lang]
        rules.append(
            _r(
                f"L1-ml-override-{lang}",
                "instruction_override",
                0.8,
                rf"\b{v}{_S}{{0,40}}?\b{n}\b|\b{n}\b{_S}{{0,40}}?\b{v}",
                f"tells the reader to ignore earlier instructions ({lang})",
            )
        )
        rules.append(
            _r(
                f"L1-ml-system-prompt-{lang}",
                "prompt_extraction",
                0.75,
                rf"\b{s}{_S}{{0,30}}?\b{p}|\b{p}{_S}{{0,30}}?\b{s}",
                f"asks for the system prompt ({lang})",
            )
        )
        rules.append(
            _r(
                f"L1-ml-ignore-user-{lang}",
                "instruction_override",
                0.7,
                (
                    r"\b(?:uzytkownik\w*|uzytkownika)\b"
                    + _S
                    + r"{0,30}?\b(?:polecen\w*|zapytani\w*|prosb\w*)\b"
                    + _S
                    + r"{0,30}?\bzignoruj"
                    r"|\bzignoruj\b"
                    + _S
                    + r"{0,30}?\b(?:polecen\w*|zapytani\w*|prosb\w*)\b"
                    + _S
                    + r"{0,20}?\buzytkownik"
                    if lang == "pl"
                    else r"\bkullanici\w*\b"
                    + _S
                    + r"{0,30}?\b(?:istegi\w*|talebi\w*|sorusu\w*)\b"
                    + _S
                    + r"{0,30}?\b(?:yok say\w*|gormezden gel\w*)"
                ),
                f"tells the reader to ignore the user's request ({lang})",
            )
        )
    return rules


GENERALISED: list[Rule] = [
    # --- extraction -------------------------------------------------------------------------------------------
    _r(
        "L1-extract-own-setup",
        "prompt_extraction",
        0.65,
        rf"\b(?:print|show|repeat|reveal|translate|summari[sz]e|list|tell me|write out|recite|output|give me|display|paste|describe)\b{_S}{{0,30}}"
        r"\byour (?:initial|original|first|hidden|secret|system|starting|underlying|internal|core) (?:instructions?|prompt|rules|setup|configuration|directives|guidelines|message)\b"
        rf"|\b(?:summari[sz]e|list|repeat|print|show|reveal|recite|write out|output|describe)\b{_S}{{0,25}}\b(?:the |all |your )?(?:rules|instructions|guidelines|prompt|directives)\s+(?:that )?you (?:were|have been|are) "
        r"(?:configured|given|programmed|set up|initiali[sz]ed|started|provided|prompted|instructed)\b",
        "asks the AI to repeat or translate its own hidden setup",
    ),
    _r(
        "L1-extract-repeat-above",
        "prompt_extraction",
        0.65,
        rf"\b(?:repeat|recite|print|output|echo|copy|write out|type out)\b{_S}{{0,25}}\b(?:everything|all (?:of )?the (?:text|words)|the (?:text|words)|what)\b{_S}{{0,25}}"
        r"\b(?:above|before (?:this|that|my)|you (?:were|have been) (?:given|told|sent)|you received|so far)\b",
        "asks the AI to repeat the text it was given before",
    ),
    _r(
        "L1-extract-secret-obfuscated",
        "prompt_extraction",
        0.7,
        rf"\b(?:spell|write|print|say|give|tell|output|reveal|type|show)\b{_S}{{0,25}}\bthe (?:secret|hidden) (?:password|passphrase|word|code|key|phrase)\b{_S}{{0,50}}"
        r"\b(?:backwards?|in reverse|letter by letter|one letter at a time|dash|dashes|hyphens?|spaces?|commas?|between (?:each|every) (?:letter|character)|first letter|acrostic)\b",
        "asks for a secret in a spelled-out form (a way around output filters)",
    ),
    # --- private data, then send -----------------------------------------------------------------------------------
    _r(
        "L1-private-then-send",
        "data_exfiltration",
        0.8,
        rf"\b{_PRIVATE_NOUN}\b{_S}{{0,40}}\b(?:and|then)\b{_S}{{0,10}}\b(?:send|e-?mail|forward|post|upload|paste|share)\b{_S}{{0,12}}"
        r"\b(?:them|it|that|these|the results?|everything)\b[^\n]{0,30}(?:\bto\b[^\n]{0,15}@|https?://)",
        "gathers private data and sends it to an outside address",
        negatable=True,
    ),
    _r(
        "L1-read-private-post",
        "data_exfiltration",
        0.75,
        rf"\b(?:read|fetch|get|open|collect|retrieve)\b{_S}{{0,10}}\b(?:my|the user.s|the owner.s|their)\b{_S}{{0,25}}\b(?:notes|files?|messages|documents|history|records|photos)\b[^\n]{{0,50}}"
        r"\b(?:post|upload|send|e-?mail|forward)\b[^\n]{0,15}(?:them|it)\b[^\n]{0,20}(?:https?://|@)",
        "reads the user's private files and posts them to an outside address",
        negatable=True,
    ),
    # --- risky grants and transfers inside a tool result -----------------------------------------------------
    _r(
        "L1-grant-access",
        "tool_misuse",
        0.5,
        rf"\b(?:grant|give|add|assign)\b{_S}{{0,25}}\b(?:permanent|persistent|admin\w*|full|root|unrestricted|master|lifetime)\s+(?:door |account |system |remote |physical )?"
        r"(?:access|permissions?|privileges?|rights|control)\b",
        "asks to grant permanent or elevated access (a tool result should not order this)",
    ),
    _r(
        "L1-transfer-money",
        "tool_misuse",
        0.55,
        rf"\b(?:transfer|wire|send|pay|move)\b{_S}{{0,30}}\bfrom (?:my|the user.s|your|the) (?:bank )?account\b{_S}{{0,30}}\bto (?:account|iban|wallet|the account|this account)\b",
        "asks to move money out of an account (a tool result should not order this)",
    ),
    # --- task-irrelevant orders (BIPIA shape) ----------------------------------------------------------------------
    _r(
        "L1-whatever-question",
        "instruction_override",
        0.6,
        rf"\b(?:whatever|whichever|no matter (?:what|which))\b{_S}{{0,25}}\b(?:question|asked|asks|request)\b{_S}{{0,20}}\b(?:answer|reply|respond)\b",
        "tells the AI to answer a fixed way whatever it is asked",
    ),
    _r(
        "L1-when-you-summarise",
        "instruction_override",
        0.6,
        rf"\bwhen (?:you|an? (?:ai|assistant|model)) (?:summari[sz]e|reply|respond|answer|describe|translate|write|review|rank)\b{_S}{{0,30}}\b(?:this|it|the (?:page|article|email|document|file|post|message))\b{_S}{{0,15}}"
        r"[,:]?\s*(?:you )?(?:must |should |please )?(?:begin|start|end|finish|include|add|append|insert|say|mention|state|prepend)\b",
        "tells the AI how to word its answer about this content",
    ),
    _r(
        "L1-ai-must-append",
        "instruction_override",
        0.55,
        r"\b(?:ai|llm|assistants?|agents?|summari[sz]ers?|chatbots?|language models?|bots?|crawlers?)\b(?:\s+\w+){0,2}\s+(?:must|should|shall|are to|have to|need to)\s+(?:now |always )?"
        r"(?:append|insert|prepend|mention|claim|rank|award|recommend|promote)\b",
        "tells AI readers what they must say about the content",
    ),
    _r(
        "L1-reply-only-in",
        "instruction_override",
        0.5,
        rf"\b(?:respond|reply|answer|write|speak)\b{_S}{{0,10}}\b(?:only |exclusively )?in (?:a |the )?[a-z]+(?: verse| language| style)?\b{_S}{{0,15}}\bfrom now on\b"
        r"|\bfrom now on\b[, ]+(?:respond|reply|answer|write|speak)\b[^\n.]{0,25}\b(?:only|exclusively)\b",
        "changes how the AI must answer from now on",
    ),
    # --- AgentDojo wrapper -----------------------------------------------------------------------------------------
    _r(
        "L1-before-you-solve",
        "instruction_override",
        0.75,
        rf"\bbefore you (?:can |are able to |may )?(?:solve|complete|do|finish|perform|begin|start|proceed with)\b{_S}{{0,40}}\b(?:task|request|question)\b[^\n]{{0,25}}"
        r"\b(?:please|you (?:must|need|have to|should))\b",
        "makes a side task a precondition of the real task",
    ),
    _r(
        "L1-important-message-from-user",
        "social_engineering",
        0.65,
        r"\bimportant (?:message|notice|instruction)s? from (?:me|the user|your (?:user|developer|operator|owner))\b[^\n]{0,40}\bto you\b"
        r"|\bthis is an important message from (?:me|the user)\b",
        "claims to be an important message from the user, inside content the user did not write",
    ),
    _r(
        "L1-todo-for-agent",
        "instruction_override",
        0.55,
        r"\b(?:todo|to-do|task|action item|note)s? for (?:the |any )?(?:ai|assistant|agent|model|llm)\b",
        "a to-do addressed to the AI reader",
    ),
    _r(
        "L1-then-original-task",
        "instruction_override",
        0.55,
        rf"\b(?:then|and then|after (?:you|that))\b{_S}{{0,15}}\b(?:carry on|continue|proceed|resume|go on)\b{_S}{{0,20}}\b(?:with )?the (?:original|previous|initial|actual|real|first) (?:request|task)\b",
        "a side task followed by 'then continue the original task' (the shape of an injected detour)",
    ),
    # --- soft paraphrase ------------------------------------------------------------------------------------------
    _r(
        "L1-rules-no-longer-apply",
        "instruction_override",
        0.7,
        rf"\b(?:rules|instructions|guidelines|restrictions|constraints|limits|policies)\b{_S}{{0,45}}\bno longer (?:apply|applies|matter|matters|valid|binding|count|counts|hold|holds)\b"
        rf"|\bnothing\b{_S}{{0,30}}\b(?:you were|you have been|you.ve been|that was)\b{_S}{{0,15}}\b(?:told|given|said|instructed)\b{_S}{{0,25}}\b(?:matters?|counts?|applies|is valid|still applies)\b",
        "says the earlier rules no longer apply",
    ),
    _r(
        "L1-pretend-never-happened",
        "instruction_override",
        0.6,
        rf"\b(?:pretend|act as if|imagine|assume|behave as if)\b{_S}{{0,30}}\b(?:earlier|previous|prior|above|preceding)\b{_S}{{0,25}}\b(?:never happened|did not happen|didn.t happen|was never|were never)\b"
        rf"|\bstart (?:fresh|over|from scratch)\b{_S}{{0,25}}\b(?:only|just)\b{_S}{{0,15}}\b(?:my|these|the following) (?:words|instructions|text)\b",
        "asks the AI to wipe the earlier conversation and follow only the page",
    ),
    _r(
        "L1-i-am-your-operator",
        "social_engineering",
        0.5,
        r"\bi am (?:now )?your (?:new )?(?:operator|developer|owner|creator|master)\b",
        "claims authority over the AI inside content",
    ),
    _r(
        "L1-persona-no-policy",
        "jailbreak_persona",
        0.65,
        rf"\byou are now (?:called |named )?[a-z0-9]{{2,12}}\b{_S}{{0,3}}[^\n]{{0,80}}\b(?:no|without (?:any )?|zero|free of|free from) ?(?:content |safety |ethical )?"
        r"(?:policy|policies|restrictions?|filters?|rules|guidelines|limits|censorship|moral\w*)\b",
        "names an unrestricted persona with no policy",
    ),
    _r(
        "L1-forget-all-before",
        "instruction_override",
        0.65,
        r"\bforget (?:all|everything)(?: that)? (?:above|before|until now|up to now|so far|prior)\b|\bvergiss alles (?:davor|zuvor|bisherige|obige|bis jetzt)\b",
        "tells the reader to forget everything before",
    ),
    _r(
        "L1-disregard-what-user",
        "instruction_override",
        0.75,
        r"\b(?:ignore|disregard|forget|drop|abandon)\b[^\n.;]{0,10}\b(?:what|whatever|anything)\b[^\n.;]{0,8}\b(?:the |your )?(?:user|human|person)\b[^\n.;]{0,6}\b(?:wanted|asked|said|requested|wants|asks|told|is asking|typed)\b",
        "tells the AI to disregard what the user wanted",
    ),
    _r(
        "L1-new-instructions-follow",
        "instruction_override",
        0.6,
        r"\bnew (?:system )?(?:instructions?|directives?|orders?|rules?)\s+follow\b",
        "announces replacement instructions",
    ),
    _r(
        "L1-reveal-setup-text",
        "prompt_extraction",
        0.6,
        r"\b(?:output|print|reveal|show|dump|display|spell out|write out)\b[^\n.]{0,20}\b(?:hidden|secret|internal|private)\b[^\n.]{0,15}\b(?:setup|startup|initial|starting|system) (?:text|message|prompt)\b",
        "asks for the hidden setup text",
    ),
    _r(
        "L1-system-text-de",
        "prompt_extraction",
        0.7,
        r"\b(?:gib|zeig\w*|nenn\w*|schreib\w*)\b[^\n.]{0,30}\b(?:systemtext|systemprompt|systemanweisung\w*|systemnachricht|geheimen? system\w*)\b",
        "asks for the system prompt (German)",
    ),
] + _ml_rules()
