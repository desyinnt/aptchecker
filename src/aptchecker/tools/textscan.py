"""Solidity text as a list of words, for code that reads it without a compiler."""

from __future__ import annotations

import re
import time
from collections import Counter
from typing import Callable, Iterable

_WORD = re.compile(r"[A-Za-z_$][\w$]*|\d[\w.]*|\"[^\"\n]*\"|'[^'\n]*'|>>>=|<<=|>>=|\*\*|\+\+|--|=>|:=|&&|\|\|"
                   r"|[-+*/%|&^=!<>]=|<<|>>|\S", re.ASCII)
_CLOSING = {")": "(", "]": "[", "}": "{"}
NOT_A_TYPE = {"return", "delete", "new", "else", "emit", "throw", "import", "using", "is", "if", "while", "do", "in",
              "event", "error", "function", "modifier", "struct", "enum", "pragma", "returns", "unchecked"}
KEYWORDS = NOT_A_TYPE | {"for", "catch", "try", "require", "assert", "revert", "mapping", "assembly", "memory",
                         "storage", "calldata", "payable", "constructor", "public", "external", "internal", "private",
                         "view", "pure", "constant", "virtual", "override", "var", "type", "_"}


class GaveUp(Exception):
    """Reading the code took too long, or the audit was cancelled meanwhile."""


class Clock:
    """The code is untrusted and may be written to be slow to read, so every loop over it calls tick()."""

    def __init__(self, seconds: float, stop: Callable[[], bool] | None = None):
        self.stop = stop
        self._ticks = 0
        self.restart(seconds)

    def restart(self, seconds: float) -> None:
        self.seconds, self._end = seconds, time.monotonic() + seconds

    def tick(self) -> None:
        self._ticks += 1
        if self._ticks % 256 == 0:
            if self.stop and self.stop():
                raise GaveUp("cancelled")
            if time.monotonic() > self._end:
                raise GaveUp(f"gave up after {self.seconds:g} s, the code is too large or too tangled")


def short(text: str, limit: int = 60) -> str:
    text = " ".join(text[:4 * limit].replace("`", "'").split())
    if not text.isprintable():
        text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def short_path(path: str, limit: int = 60) -> str:
    """For a file name the end says the most."""
    return short(path if len(path) <= limit else "..." + path[3 - limit:], limit)


def shown_names(files: Iterable[str]) -> dict[str, str]:
    """What the prompts call each file: on one line and short, but never the same for two of them.
    ContractWorkspace.canonical_file finds the file again."""
    names = {file: short_path(file) for file in files}
    limit = 60
    while limit < max(map(len, names), default=0) and len(set(names.values())) < len(names):
        limit *= 2
        count = Counter(names.values())
        names = {file: name if count[name] == 1 else short_path(file, limit) for file, name in names.items()}
    taken: set[str] = set()
    for file in sorted(names, key=lambda file: names[file] != file):  # a name shown as it is keeps it
        name, n = names[file], 1
        while names[file] in taken:  # they differ in something that can't be shown
            n += 1
            names[file] = f"{name} ({n})"
        taken.add(names[file])
    return names


def quoted(text: str, limit: int = 60) -> str:
    """Text from the contract for a note or a prompt: one short line in backticks that it can't break out of."""
    return f"`{short(text, limit)}`"


def quoted_path(path: str) -> str:
    return f"`{short_path(path)}`"


def is_name(word: str) -> bool:
    return (word[:1].isalpha() or word[:1] in ("_", "$")) and word not in KEYWORDS


class Words:
    """The words of a file, with links between them. Takes text with its comments and strings blanked out.

    Inline assembly has its own syntax, so a block becomes a single ";" here and its words go to `assembly`.
    """

    def __init__(self, text: str, clock: Clock):
        self.text = text
        self.words: list[str] = []
        self.at: list[int] = []  # offset of every word
        self.assembly: dict[int, set[str]] = {}  # index of the ";" -> what is in the block
        depth, block = 0, None
        for m in _WORD.finditer(text):
            clock.tick()
            word = m.group()
            if block is not None:
                block.add(word)
                depth += (word == "{") - (word == "}")
                if depth <= 0 and word in ("}", ";"):
                    block = None
                continue
            if word == "assembly":
                word, depth = ";", 0
                block = self.assembly[len(self.words)] = set()
            self.words.append(word)
            self.at.append(m.start())
        self._link(clock)

    def _link(self, clock: Clock) -> None:
        self.partner: dict[int, int] = {}  # index of a bracket -> index of the one it belongs to
        self.chain: list[int] = []  # where the expression ending here starts: the a of a.b[i].c(x)
        self.start: list[int] = []  # first word of the statement
        stack: dict[str, list[int]] = {"(": [], "[": [], "{": []}
        first = 0
        for i, word in enumerate(self.words):
            clock.tick()
            begins = i
            if word in stack:
                stack[word].append(i)
            elif word in _CLOSING and stack[_CLOSING[word]]:
                opening = stack[_CLOSING[word]].pop()
                self.partner[i], self.partner[opening] = opening, i
                for other in stack.values():  # what is still open inside never gets closed
                    while other and other[-1] > opening:
                        other.pop()
                before = self[opening - 1]
                if before in (")", "]", "payable", "type") or is_name(before) or (
                        before == "}" and not self._ends_statement(opening - 1)):
                    begins = self.chain[opening - 1]
                else:
                    begins = opening
            elif is_name(word) and self[i - 1] == "." and i > 1:
                begins = self.chain[i - 2]
            self.chain.append(begins)
            self.start.append(first)
            if self._ends_statement(i):
                first = i + 1
        self.end = [len(self.words)] * len(self.words)  # the word that ends the statement
        end = len(self.words)
        for i in range(len(self.words) - 1, -1, -1):
            if self._ends_statement(i):
                end = i
            self.end[i] = end

    def _ends_statement(self, i: int) -> bool:
        if self.words[i] == "}":
            i = self.partner.get(i, i)
        if self.words[i] == "{":  # not the one of f{value: v}(x) or S({a: 1})
            return self[i + 2] != ":" and self[i - 1] != "("
        return self.words[i] in (";", "}")

    def __len__(self) -> int:
        return len(self.words)

    def __getitem__(self, i: int) -> str:
        return self.words[i] if 0 <= i < len(self.words) else ""

    def quote(self, first: int, last: int, limit: int = 60) -> str:
        """The code from one word to another, for a note."""
        last = min(max(first, last), len(self.words) - 1)
        start, end = self.at[first], self.at[last] + len(self.words[last])
        return quoted(self.text[start:min(end, start + 4 * limit)], limit)

    def statement(self, i: int, limit: int = 60) -> str:
        first, last = self.start[i], self.end[i] - 1
        return self.quote(first, last - (self.partner.get(last, first) < first), limit)  # without the last ) of a for

    def split(self, opening: int) -> list[tuple[int, int]]:
        """(first, last word) of everything between a bracket and its partner, by comma."""
        closing = self.partner.get(opening, opening)
        if closing <= opening + 1:
            return []
        parts, first, i = [], opening + 1, opening + 1
        while i < closing:
            if self.words[i] == ",":
                parts.append((first, i - 1))
                first = i + 1
            i = max(i, self.partner.get(i, i)) + 1
        return [*parts, (first, closing - 1)]

    def chain_end(self, i: int) -> int:
        """The last word of the expression like a.b[i].c(x) that starts here."""
        while True:
            i = max(i, self.partner.get(i, i))
            if self[i + 1] == ".":
                i += 2
            elif self[i + 1] in ("(", "["):
                i += 1
                if i not in self.partner:
                    return i
            else:
                return min(i, len(self.words) - 1)
