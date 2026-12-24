"""A second look at risky functions that nobody discussed.

Auditors report a handful of findings each, and nothing tells us whether they passed over the rest
of the contract because it is fine or because they ran out of room. This picks the functions that
no finding mentions and no auditor opened, puts the ones that could do the most damage first, and
gives the top few to one more auditor.

The listing in the prompt holds the whole contract, so an auditor may well have considered a
function without opening it. "Overlooked" only means there is no sign that it did.
"""

from __future__ import annotations

import re

from ..models import AgentTrace, Finding
from ..prompts import Lens
from ..tools.facts import EFFECTS, QUESTION_LIMIT, CodeFacts, FunctionFacts
from .claims import COMPARED, mentioned_names

MAX_FUNCTIONS = 5  # as many as an auditor may report on by default

_POWER = re.compile(r"owner|admin|author|govern|minter|operator|controller|creator|master|role|implementation",
                    re.IGNORECASE)
_BOOKS = re.compile(r"balance|supply|allow|share|stake|deposit|credit|reward|debt|price|rate", re.IGNORECASE)


def overlooked(facts: CodeFacts, findings: list[Finding], traces: list[AgentTrace],
               limit: int = MAX_FUNCTIONS) -> list[FunctionFacts]:
    """Functions anyone can call that change something and got no attention, riskiest first."""
    discussed = set()
    for f in findings:
        discussed |= set(re.findall(r"\w+", f.function_name))
        discussed |= mentioned_names("\n".join((f.vulnerability, f.reason, f.exploit_scenario)))
    facts.clock.restart(QUESTION_LIMIT)
    opened = _opened(facts, traces)
    left = [f for f in facts.functions if f.entry and f.name not in discussed and f not in opened
            and facts.does(f, *EFFECTS, "unknown")]
    left.sort(key=lambda f: risk(f, facts), reverse=True)
    return left[:limit]


def _opened(facts: CodeFacts, traces: list[AgentTrace]) -> list[FunctionFacts]:
    main = next(iter(facts.files))
    files = {shown: file for file, shown in facts.shown.items()}
    opened: list[FunctionFacts] = []
    lines: set[tuple[str, int]] = set()
    for arguments in (a for t in traces for a in t.code_read):
        if arguments.get("name"):
            opened += facts.find(str(arguments["name"]), contract=str(arguments.get("contract") or ""))
            continue
        try:
            start, end = sorted((int(arguments["start"]), int(arguments["end"])))
        except (KeyError, TypeError, ValueError):
            continue
        file = str(arguments.get("file") or main).strip("` ")
        # read_lines returns at most 200 lines
        lines |= {(files.get(file, file), n) for n in range(start, min(end, start + 199) + 1)}
    return opened + [f for f in facts.functions
                     if all((f.file, n) in lines for n in range(f.info.start_line, f.info.end_line + 1))]


def risk(fn: FunctionFacts, facts: CodeFacts) -> tuple[bool, int]:
    """What could go wrong if this function is broken. The points only have to give a sensible order."""
    writes = " ".join(s.what for s in facts.sites(fn, "write"))
    points = 3 * bool(_POWER.search(writes)) + 3 * facts.does(fn, "ether", "selfdestruct", "wild")
    points += 2 * bool(_BOOKS.search(writes)) + 2 * facts.does(fn, "token")
    points += facts.does(fn, "call") + bool(facts.after_call(fn)) + bool(writes)
    looks = facts.sites(fn, "caller")
    # where msg.sender is compared with something, it may be for trusted callers only: after everything else
    return not any(COMPARED.search(s.what) for s in looks), points + (not looks)


def lens_for(facts: CodeFacts, findings: list[Finding], traces: list[AgentTrace]) -> Lens | None:
    """The role of the extra auditor, or None if there is nothing to look at.

    The functions go in here and not in a note: the prompt before the role stays the one the others had, and most of
    it can be read from the provider's cache."""
    functions = overlooked(facts, findings, traces)
    if not functions:
        return None
    listing = "\n".join(f"- {facts.summary(f)}" for f in functions)
    return Lens("second_look", "the auditor who checks what the others left out",
                "Other auditors have been over this contract. Nobody mentioned or opened the functions below, which "
                f"were picked for what their code does:\n\n{listing}\n\nOpen each one with get_function, along with "
                "the code it depends on, and report the problems you find in them. Leave out the rest of the contract. "
                "The list was made by reading the text automatically and says nothing about whether there is a bug: if "
                "they are fine, submit an empty list.")
