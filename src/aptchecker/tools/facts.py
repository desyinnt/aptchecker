"""What each function does, read from the source without a compiler.

For every function: where it uses the caller's address, which state it writes, where it calls out or moves
value, and which arithmetic it has. Helpers and modifiers are followed, so a public function also
carries what they do.

This matches text, it doesn't understand it. A fact says "line 12 has this", never "only the owner
can get past line 12", and nothing here can show that something is impossible. What can't be resolved
(a library that isn't loaded, a call through a function pointer) is kept as an "unknown" site.
"""

from __future__ import annotations

import bisect
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Iterator

from .flow import _ignore_header_comments
from .solidity import (_PRAGMA_RE, KNOWN_SOLC_VERSIONS, ContractInfo, FunctionInfo, SoliditySource, _satisfies,
                       normalize_function_name)
from .textscan import Clock, GaveUp, Words, is_name, quoted, quoted_path, shown_names

TIME_LIMIT = 3.0  # seconds for reading the code; ordinary contracts take a few milliseconds
QUESTION_LIMIT = 1.0  # and for each thing asked about it later
MAX_FOLLOWED = 200  # helpers followed from one function
MAX_SITES = 100  # kept per function and kind
MAX_ROWS = 100  # functions in one listing
MAX_ITEMS = 12  # places in one line of it
MAX_CONDITION = 160  # characters of a condition; half of one would say something else

_READ_ONLY = re.compile(r"\b(view|pure|constant)\b")
_ELEMENTARY = re.compile(r"(u?int\d*|address|bool|byte|bytes\d+|u?fixed\w*)$")
_LOCATIONS = ("memory", "storage", "calldata")
_BEFORE_NAME = (*_LOCATIONS, "payable", "internal", "external", "view", "pure", "var")
_BUILTINS = {"keccak256", "sha3", "sha256", "ripemd160", "ecrecover", "addmod", "mulmod", "blockhash", "blobhash",
             "gasleft", "string", "bytes", "Error", "Panic"}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>=", ">>>=", "++", "--", "delete"}
_MATH = {"+", "-", "*", "**", "<<", "+=", "-=", "*=", "<<=", "++", "--"}
_UNITS = {"wei", "gwei", "szabo", "finney", "ether", "seconds", "minutes", "hours", "days", "weeks", "years"}
_LOW_LEVEL = ("call", "delegatecall", "callcode", "staticcall")
_BLOCK_VALUES = {"timestamp": "time", **dict.fromkeys(
    ("number", "difficulty", "prevrandao", "coinbase", "blockhash", "gaslimit"), "block")}
_SOURCES = {"abi", "block", "msg", "tx", "string", "bytes"}  # things with members that aren't contracts
_IN_ASSEMBLY = {"sstore": ("wild",), "delegatecall": ("delegatecall", "wild", "call"),
                "callcode": ("delegatecall", "wild", "call"), "call": ("call", "ether"), "create": ("create", "ether"),
                "create2": ("create", "ether"), "staticcall": ("view_call",), "selfdestruct": ("selfdestruct",),
                "caller": ("caller",), "origin": ("tx_origin",), "timestamp": ("time",), "number": ("block",)}
# characters that end a line for solc but not for our comment filter
_ODD_LINE_ENDS = re.compile("[\r\x0b\x0c\x85\u2028\u2029]")

# what a condition on the caller does, see _Reader._condition
REVERTS = ("requires", "stops if")
LEAVES = ("returns if", "only goes on if")

# "wild" is code that may write any storage slot: sstore, delegatecall, an array whose length can wrap
EFFECTS = ("write", "wild", "call", "create", "ether", "token", "selfdestruct")


@dataclass(frozen=True, order=True)
class Site:
    """Something in the text at one place. `what` is quoted from the code."""

    line: int
    kind: str
    what: str
    file: str = ""
    where: str = ""  # Contract.function it is written in, maybe a helper of the function asked about
    note: str = ""  # for "caller", what happens with the condition in `what`, see _Reader._condition


@dataclass(eq=False)
class _Contract:
    info: ContractInfo
    file: str
    words: Words
    variables: dict[str, str]  # declared here: name -> type
    using: list[str] = field(default_factory=list)  # names after `using`; "" for `using {f} for T`
    lineage: list["_Contract"] = field(default_factory=list)  # itself, then its bases, most derived first
    libraries: list["_Contract | None"] = field(default_factory=list)  # attached with `using`, None: not loaded
    functions: dict[tuple[str, bool], list["FunctionFacts"]] = field(default_factory=lambda: defaultdict(list))

    @property
    def name(self) -> str:
        return self.info.name


@dataclass(eq=False)
class FunctionFacts:
    info: FunctionInfo
    file: str
    contract: _Contract
    read_only: bool  # declared view, pure or constant
    entry: bool  # anyone can send a transaction to it
    modifiers: list[list["FunctionFacts"]] = field(default_factory=list)  # in order, each with its overrides
    # what the body has, in the order it takes effect: sites, and lists of functions a call may land in
    steps: list[tuple[int, "Site | list[FunctionFacts]"]] = field(default_factory=list)
    placeholder: int = 0  # for modifiers: where the function runs
    always: list[list["FunctionFacts"]] = field(default_factory=list)  # helpers and modifiers that run whenever it does
    _reach: list[Site] | None = None

    @property
    def name(self) -> str:
        return self.info.name

    @property
    def qualified_name(self) -> str:
        return self.info.qualified_name

    def uses(self) -> Iterator["FunctionFacts"]:
        """The helpers and modifiers this function names itself."""
        for group in (*self.modifiers, *(s for _, s in self.steps if isinstance(s, list))):
            yield from group


def allowed_versions(files: Iterable[SoliditySource]) -> list[tuple[int, int, int]]:
    """Known solc releases that every pragma accepts; empty if there's no pragma or nothing fits."""
    pragmas = [[re.findall(r"(?:\^|~|>=|<=|>|<|=)?\s*v?\d+(?:\.\d+){0,2}", option) for option in p.split("||")]
               for p in {p for src in files for p in _PRAGMA_RE.findall(src.masked)}]
    if not pragmas:
        return []
    return [v for v in KNOWN_SOLC_VERSIONS
            if all(any(all(_satisfies(v, part) for part in option) for option in options) for options in pragmas)]


class CodeFacts:
    """Facts about every function in a set of files. Raises GaveUp if reading them takes too long."""

    def __init__(self, files: dict[str, SoliditySource], missing_imports: Iterable[str] = (),
                 stop: Callable[[], bool] | None = None, seconds: float = TIME_LIMIT):
        self.files = files
        self.shown = shown_names(files)
        self.clock = Clock(seconds, stop)
        self.versions = allowed_versions(files.values())
        self.gaps = [f"{quoted_path(name)} isn't loaded" for name in missing_imports]
        self.contracts: list[_Contract] = []
        self.functions: list[FunctionFacts] = []
        self.other_names: set[str] = set()  # events, structs, enums and so on: used like functions, but aren't
        self.structs: set[str] = set()
        self._by_name: dict[str, list[_Contract]] = defaultdict(list)
        self._everywhere: list[str] = []  # names after `using` outside of contracts
        self._derived: dict[_Contract, list[_Contract]] = defaultdict(list)
        self._found: dict[tuple, list[FunctionFacts]] = {}
        self._contains: dict[str, bool] = {}
        for file, src in files.items():
            self._load(file, src)
        self._inherit()
        self.read_only = self._always(lambda f: f.read_only)
        self.returning = self._always(lambda f: bool(f.info.returns))
        self._users: dict[FunctionFacts, dict[FunctionFacts, None]] = defaultdict(dict)
        for fn in self.functions:
            _Reader(self, fn).read()
            for used in fn.uses():
                self.clock.tick()
                self._users[used][fn] = None

    def _always(self, test: Callable[[FunctionFacts], bool]) -> set[tuple[str, int]]:
        """(name, number of parameters) for which every loaded function passes the test."""
        plain = [((f.name, len(f.info.params)), f) for f in self.functions
                 if f.info.kind == "function" and f.contract.info.kind != "library"]
        return {key for key, _ in plain} - {key for key, f in plain if not test(f)}

    # --- contracts and inheritance

    def _load(self, file: str, src: SoliditySource) -> None:
        w = Words(src.masked, self.clock)
        if _ODD_LINE_ENDS.search(src.text):
            self.gaps.append(f"`{self.shown[file]}` has unusual line breaks")
        if w.words.count("import") != len(src.imports):
            self.gaps.append(f"`{self.shown[file]}` has an import that can't be read")
        contracts = {c.name: _Contract(c, file, w, {v.name: v.type for v in c.state_vars}) for c in src.contracts}
        for i, word in enumerate(w.words):
            self.clock.tick()
            if word in ("event", "struct", "enum", "error", "type") and is_name(w[i + 1]):
                self.other_names.add(w[i + 1])
            elif word == "using":
                around = [c for c in contracts.values() if c.info.body_span[0] <= w.at[i] < c.info.body_span[1]]
                name = "" if w[i + 1] == "{" else w[w.chain_end(i + 1)]
                (around[-1].using if around else self._everywhere).append(name)
        for name, c in contracts.items():
            self.structs.update(c.info.structs)
            self.contracts.append(c)
            self._by_name[name].append(c)
        for f in map(_ignore_header_comments, src.functions):
            self.clock.tick()
            c = contracts[f.contract]
            entry = (f.kind in ("function", "fallback", "receive") and f.visibility not in ("internal", "private")
                     and f.body_span is not None and c.info.kind == "contract")  # public was the default once
            fn = FunctionFacts(f, file, c, _READ_ONLY.search(f.masked_header) is not None, entry)
            c.functions[f.name, f.kind == "modifier"].append(fn)
            self.functions.append(fn)

    def contract(self, name: str, file: str) -> _Contract | None:
        """By name. None if it isn't loaded, or if several files have one and none of them is this file."""
        found = self._by_name.get(name.rsplit(".", 1)[-1], [])
        return next((c for c in found if c.file == file), found[0] if len(found) == 1 else None)

    def _inherit(self) -> None:
        try:
            for c in self.contracts:
                self._linearise(c)
        except RecursionError:
            raise GaveUp("gave up on the inheritance, it is too deep") from None
        for c in self.contracts:
            using = dict.fromkeys(self._everywhere)
            for base in c.lineage:
                self.clock.tick()
                self._derived[base].append(c)
                using.update(dict.fromkeys(base.using))
            c.libraries = list(dict.fromkeys(self.contract(name, c.file) for name in using))

    def _linearise(self, c: _Contract, above: tuple = ()) -> list[_Contract]:
        """Sets c.lineage, the order solc looks functions up in (C3)."""
        if c.lineage:
            return c.lineage
        bases = []
        for name in reversed(c.info.bases):
            base = self.contract(name, c.file)
            if base is None or base is c or base in above:
                self.gaps.append(f"the base {quoted(name)} of {quoted(c.name)} isn't loaded or isn't unique")
            elif base not in bases:
                bases.append(base)
        lists = [self._linearise(b, (*above, c)) for b in bases] + [bases]
        waiting = Counter(x for one in lists for x in one[1:])  # contracts that something else comes before
        heads = [0] * len(lists)
        c.lineage = [c]
        while first := [one[n] for one, n in zip(lists, heads, strict=True) if n < len(one)]:
            self.clock.tick()
            chosen = next((x for x in first if not waiting[x]), first[0])
            if chosen not in c.lineage[-1:]:
                c.lineage.append(chosen)
            for k, one in enumerate(lists):
                if heads[k] < len(one) and one[heads[k]] is chosen:
                    heads[k] += 1
                    waiting.subtract(one[heads[k]:heads[k] + 1])
        return c.lineage

    def lookup(self, c: _Contract, name: str, nargs: int | None, modifier: bool = False,
               how: str = "") -> list[FunctionFacts]:
        """What a call by name may land in. A contract derived from c can override it or slip into `super`.

        `how` is "super", or "exact" for a call like Base.f().
        """
        key = (c, name, nargs, modifier, how)
        if key not in self._found:
            found: dict[FunctionFacts, None] = {}
            for derived in [c] if how == "exact" else self._derived[c]:
                for x in derived.lineage[derived.lineage.index(c) + 1 if how == "super" else 0:]:
                    self.clock.tick()
                    here = [f for f in x.functions.get((name, modifier), ())
                            if f.info.body_span and (nargs is None or len(f.info.params) == nargs)]
                    if here:
                        found.update(dict.fromkeys(here))
                        break
            self._found[key] = list(found)
        return self._found[key]

    def variable_type(self, c: _Contract, name: str) -> str | None:
        for x in c.lineage:
            self.clock.tick()
            if name in x.variables:
                return x.variables[name]
        return None

    # --- following helpers and modifiers

    def followed(self, fn: FunctionFacts) -> list[FunctionFacts]:
        """fn and the helpers and modifiers it uses, directly or not. Stops after MAX_FOLLOWED."""
        return self._collect(fn, lambda f: f.uses(), MAX_FOLLOWED + 1)

    def callers(self, fn: FunctionFacts) -> list[FunctionFacts]:
        """Functions that use fn, directly or not."""
        return self._collect(fn, lambda f: self._users.get(f, ()), len(self.functions))[1:]

    def _collect(self, fn: FunctionFacts, more: Callable, limit: int) -> list[FunctionFacts]:
        found = {fn: None}
        queue = [fn]
        for current in queue:
            for f in more(current) if len(queue) < limit else ():
                self.clock.tick()
                if f not in found:
                    found[f] = None
                    queue.append(f)
        return queue

    def reach(self, fn: FunctionFacts) -> list[Site]:
        """The sites of fn and of everything it uses."""
        if fn._reach is None:
            functions = self.followed(fn)
            sites = dict.fromkeys(s for f in functions for _, s in f.steps if isinstance(s, Site))
            fn._reach = list(sites)[:MAX_SITES * 20]
            if len(functions) > MAX_FOLLOWED or len(sites) > len(fn._reach):
                fn._reach.append(Site(fn.info.start_line, "unknown", "more helpers than were followed", fn.file,
                                      fn.qualified_name))
        return fn._reach

    def sites(self, fn: FunctionFacts, *kinds: str) -> list[Site]:
        return sorted(s for s in self.reach(fn) if s.kind in kinds)

    def does(self, fn: FunctionFacts, *kinds: str) -> bool:
        return any(s.kind in kinds for s in self.reach(fn))

    def after_call(self, fn: FunctionFacts) -> list[tuple[Site, Site]]:
        """(external call, state write that comes later) in fn or one of its helpers, one pair per variable.

        This is the order of the text with helpers put in place. The two may be in different branches."""
        pairs: dict[str, tuple[Site, Site]] = {}
        for f in self.followed(fn):
            call = None
            for group in self._in_order(f):
                for s in group if call else ():
                    self.clock.tick()
                    if s.kind == "write" and (s.what not in pairs or gas_limited(pairs[s.what][0])):
                        pairs[s.what] = call, s
                if call is None or gas_limited(call):
                    calls = [s for s in group if s.kind == "call"]
                    call = next((s for s in calls if not gas_limited(s)), call or (calls[0] if calls else None))
        return sorted(pairs.values())

    def _in_order(self, fn: FunctionFacts) -> Iterator[list[Site]]:
        """Everything fn does, first to last. What a helper does is one step."""
        used = [m for group in fn.modifiers for m in group]
        inf = float("inf")
        for f, start, end in (*((m, 0, m.placeholder) for m in used), (fn, 0, inf),
                              *((m, m.placeholder, inf) for m in reversed(used))):
            for at, s in f.steps:
                self.clock.tick()
                if start <= at < end:
                    yield [s] if isinstance(s, Site) else [x for t in s for x in self.reach(t)]

    def guards(self, fn: FunctionFacts) -> list[Site]:
        """Conditions with the caller's address in them that are tested whenever fn runs."""
        found = []
        for f in self._collect(fn, lambda f: [group[0] for group in f.always if len(group) == 1], MAX_FOLLOWED + 1):
            leaves = f is fn or any(f in group for group in fn.modifiers)  # a helper that returns only ends itself
            found += [s for _, s in f.steps if isinstance(s, Site) and s.kind == "caller"
                      and (s.note in REVERTS or leaves and s.note in LEAVES)]
        return found

    def before(self, fn: FunctionFacts, site: Site, *kinds: str) -> Site | None:
        """Something of these kinds that fn does before it gets to `site`."""
        for group in self._in_order(fn):
            if site in group:
                break
            for s in group:
                if s.kind in kinds:
                    return s
        return None

    def seen_from(self, contract: str, fn: FunctionFacts) -> FunctionFacts:
        """fn as this contract inherits it: helpers and modifiers that it overrides are replaced by its own."""
        c = next((c for c in self.contracts if c.name.lower() == contract.lower() and fn.contract in c.lineage), None)
        if c is None or c is fn.contract:
            return fn
        copies = {fn: replace(fn, _reach=None)}
        queue = [fn]

        def chosen(targets: list[FunctionFacts]) -> list[FunctionFacts]:
            homes, used = {t.contract for t in targets}, set()
            for derived in self._derived[c]:
                self.clock.tick()
                used.add(next((x for x in derived.lineage if x in homes), None))
            targets = [t for t in targets if t.contract in used] or targets  # none for a library
            for t in targets:
                if t not in copies and len(queue) <= MAX_FOLLOWED:
                    copies[t] = replace(t, _reach=None)
                    queue.append(t)
            return [copies.get(t, t) for t in targets]

        for original in queue:
            copy = copies[original]
            copy.modifiers, copy.always = ([chosen(group) for group in groups]
                                           for groups in (original.modifiers, original.always))
            copy.steps = []
            for at, s in original.steps:
                self.clock.tick()
                copy.steps.append((at, s if isinstance(s, Site) else chosen(s)))
        self._users[copies[fn]] = self._users[fn]
        return copies[fn]

    # --- questions about the code

    @property
    def complete(self) -> bool:
        """Everything that gets compiled is loaded, so "nowhere in the code" can be said."""
        return not self.gaps

    def contains(self, pattern: str) -> bool:
        """Is this anywhere in the loaded files? Comments and strings count: code can't hide by looking like one."""
        if pattern not in self._contains:
            self.clock.tick()
            self._contains[pattern] = any(re.search(pattern, text) for src in self.files.values()
                                          for text in (src.text, src.masked))
        return self._contains[pattern]

    def can_be_below(self, major: int, minor: int) -> bool:
        """Do the pragmas let an older compiler than this in? Yes when in doubt."""
        return not self.versions or self.versions[0] < (major, minor, 0)

    def find(self, name: str, file: str = "", contract: str = "") -> list[FunctionFacts]:
        """Functions and modifiers by name. `file` and `contract` narrow it down if they fit anything."""
        wanted = normalize_function_name(name)
        found = [f for f in self.functions if normalize_function_name(f.name) == wanted]
        contract = (contract or qualifier(name)).lower()
        own = []
        for c in self.contracts if contract else ():
            if c.name.lower() == contract:
                having = {f.contract for f in found}
                nearest = next((x for x in c.lineage if x in having), None)  # it may be inherited
                own += [f for f in found if f.contract is nearest]
        found = own or found
        return [f for f in found if f.file == file] or found

    # --- as text

    def describe(self, name: str = "", contract: str = "") -> str:
        """The facts for an agent: one line per entry point, or everything about the functions called `name`."""
        self.clock.restart(QUESTION_LIMIT)
        if not name.strip():
            found = [f for f in self.functions if f.entry]
            lines = [self.summary(f) for f in found[:MAX_ROWS]]
        else:
            found = [f for f in self.find(name, contract=contract) if f.info.body_span]
            if not found:
                raise ValueError(f"No function with a body is named {name!r}.")
            contract = contract or qualifier(name)
            lines = [self._details(self.seen_from(contract, f)) + "\n" for f in found[:MAX_ITEMS]]
        if len(found) > len(lines):
            lines.append(f"... and {len(found) - len(lines)} more, ask for them by name")
        return "\n".join(lines).rstrip() or "No externally callable functions."

    def place(self, site: Site, fn: FunctionFacts | None = None) -> str:
        """Where a site is, as seen from fn: other functions and files are named."""
        inside = f" in {quoted(site.where)}" if fn and site.where != fn.qualified_name else ""
        home = fn.file if fn else next(iter(self.files))
        return f"line {site.line}{inside}" + (f" of `{self.shown[site.file]}`" if site.file != home else "")

    def summary(self, fn: FunctionFacts) -> str:
        """One line about what a function does."""
        looks = self.sites(fn, "caller")
        writes = list(dict.fromkeys(s.what for s in self.sites(fn, "write")))
        parts = [f"uses the caller's address on {self.place(looks[0], fn)}" if looks
                 else "no condition on msg.sender found"]
        parts += [f"writes {_some(writes)}"] if writes else []
        parts += [text for kind, text in (("ether", "sends ether"), ("token", "sends tokens")) if self.does(fn, kind)]
        if self.does(fn, "call"):
            parts.append("external call" + (" before a state write" if self.after_call(fn) else ""))
        parts += [kind for kind in ("selfdestruct", "delegatecall") if self.does(fn, kind)]
        parts += ["some calls couldn't be followed"] if self.does(fn, "unknown") else []
        file = "" if fn.file == next(iter(self.files)) else f"`{self.shown[fn.file]}` "
        return f"{_title(fn)} ({file}lines {fn.info.start_line}-{fn.info.end_line}): " + "; ".join(parts)

    def _details(self, fn: FunctionFacts) -> str:
        def listed(*kinds: str) -> str:
            by_text: dict[str, list[str]] = defaultdict(list)
            for s in self.sites(fn, *kinds):
                text = f"{s.note} {s.what}" if s.kind == "caller" else s.what + (f" ({s.note})" if s.note else "")
                by_text[text.strip()].append(self.place(s, fn))
            return _some([f"{what}, {' and '.join(list(dict.fromkeys(at))[:4])}" for what, at in by_text.items()],
                         "; ")

        order = [f"{c.what} ({self.place(c, fn)}) before {w.what} ({self.place(w, fn)})"
                 for c, w in self.after_call(fn)]
        old = " (the pragma allows solc before 0.8, where it can wrap)" if self.can_be_below(0, 8) else ""
        modifiers = [f.name for group in fn.modifiers for f in group]
        rows = [("modifiers", _some([quoted(m) for m in dict.fromkeys(modifiers)])),
                ("uses the caller's address", listed("caller") or ("nothing found" if fn.entry else "")),
                ("writes", listed("write")), ("external calls", listed("call", "view_call", "create")),
                ("moves value", listed("ether", "token")), ("calls that come before a write", _some(order, "; ")),
                ("arithmetic" + old, listed("math")), ("unchecked blocks", listed("unchecked")),
                ("destroys the contract", listed("selfdestruct")), ("may write any slot", listed("wild")),
                ("tx.origin", listed("tx_origin")), ("time and block values", listed("time", "block")),
                ("called by", _some(list(dict.fromkeys(quoted(f.name) for f in self.callers(fn))))),
                ("not followed", listed("unknown", "assembly"))]
        mutability = ", read-only" if fn.read_only else ", payable" if fn.info.payable else ""
        head = (f"{_title(fn)} ({fn.info.kind}, {fn.info.visibility}{mutability}, "
                f"`{self.shown[fn.file]}` lines {fn.info.start_line}-{fn.info.end_line})")
        return "\n".join([head, *(f"  {label}: {text}" for label, text in rows if text)])


def gas_limited(call: Site) -> bool:
    return call.note == "2300 gas"


def qualifier(name: str) -> str:
    """'Token.transfer(address)' -> 'Token'"""
    return name.split("(", 1)[0].rpartition(".")[0].strip()


def _title(fn: FunctionFacts) -> str:
    return quoted(fn.qualified_name).strip("`")


def _some(items: list[str], separator: str = ", ") -> str:
    more = [f"and {len(items) - MAX_ITEMS} more"] if len(items) > MAX_ITEMS else []
    return separator.join(items[:MAX_ITEMS] + more)


class _Reader:
    """Goes through one function, word by word, and notes what is there."""

    def __init__(self, facts: CodeFacts, fn: FunctionFacts):
        self.facts, self.fn, self.w = facts, fn, fn.contract.words
        self.locals: dict[str, tuple[str, str]] = {v.name: (v.type, v.location or "memory")
                                                   for v in fn.info.params + fn.info.returns if v.name}
        self.counts: Counter[str] = Counter()
        self.loop_header = 0  # end of the for (...) we are in
        self.old = facts.can_be_below(0, 5)
        self.depth = 0  # open braces
        self.branch = (0, 0)  # the last statement without braces that depends on an if or a loop
        self.either = False  # behind a && or || or ? in this statement
        self.acted = self.returned = False  # was there something with an effect, a return
        self.required: dict[int, tuple[int, int]] = {}  # require at -> first and last word of its condition
        self.skipped: dict[int, int] = {}  # start of a statement -> what comes after its `if (..)`, as far as we are

    def read(self) -> None:
        w, info = self.w, self.fn.info
        if info.body_span is None:
            return
        if info.kind != "modifier":
            self._modifiers()
        body, end = (bisect.bisect_left(w.at, offset) for offset in info.body_span)
        self.fn.placeholder = end
        for i in range(body, end):
            self.facts.clock.tick()
            word = w[i]
            self.either = word in ("&&", "||", "?") or (self.either and w.start[i] != i)
            if i in w.assembly:
                self._assembly(i)
            elif word in ("{", "}"):
                self.depth += 1 if word == "{" else -1
            elif word in ("if", "while", "for", "else", "do"):
                self._branch(i)
            elif word == "return":
                self.returned = True
            elif word == "_" and w[i + 1] == ";" and self.fn.placeholder == end:
                self.fn.placeholder = i
            elif word == "unchecked" and w[i + 1] == "{":
                self._add(i, "unchecked", "`unchecked`")
            elif is_name(word):
                self._name(i)
            if word in _ASSIGN:
                self._assignment(i)
            if word in _MATH:
                self._math(i)
        self.fn.steps.sort(key=lambda step: step[0])

    def _branch(self, i: int) -> None:
        w = self.w
        closing = w.partner.get(i + 1, i) if w[i] not in ("else", "do") else i
        if w[i] == "for":
            self.loop_header = closing
        end = w.end[closing + 1] if closing + 1 < len(w) else closing
        first = self.branch[0] if i <= self.branch[1] else i if w[i] == "for" else closing
        self.branch = first, max(end, self.branch[1])

    def _always_runs(self, i: int) -> bool:
        """Does the function get to i, unless it reverts? Doesn't look at what a caller may skip with && or ||."""
        return self.depth == 0 and not self.branch[0] < i <= self.branch[1] and not (self.returned and self.acted)

    def _add(self, i: int, kind: str, what: str, note: str = "", effective: int | None = None) -> None:
        self.counts[kind] += 1
        self.acted = self.acted or kind in EFFECTS
        if self.counts[kind] <= MAX_SITES:
            line = self.facts.files[self.fn.file].line_of(self.w.at[i])
            self.fn.steps.append((i if effective is None else effective,
                                  Site(line, kind, what, self.fn.file, self.fn.qualified_name, note)))

    def _follow(self, i: int, targets: list[FunctionFacts]) -> None:
        self.fn.steps.append((i, targets))
        if self._always_runs(i) and not self.either:
            self.fn.always.append(targets)
        self.acted = True

    def _modifiers(self) -> None:
        for name in self.fn.info.modifiers:
            targets = self.facts.lookup(self.fn.contract, name, None, modifier=True)
            if targets:
                self.fn.modifiers.append(targets)
                self.fn.always.append(targets)
            elif self.facts.contract(name, self.fn.file) is None:  # not a base constructor either
                self.fn.steps.append((-1, Site(self.fn.info.start_line, "unknown", f"modifier {quoted(name)}",
                                               self.fn.file, self.fn.qualified_name, "not loaded")))

    # --- the body

    def _name(self, i: int) -> None:
        w, word, before, after = self.w, self.w[i], self.w[i - 1], self.w[i + 1]
        if after in ("=", ";", ",", ")") and before != "." and (
                before in _BEFORE_NAME or before == "]" or is_name(before) or self._in_var_tuple(i)):
            self._declaration(i)
        elif after == "(" or (after == "{" and w[i + 3] == ":" and w[i + 2] in ("value", "gas", "salt")):
            opening = i + 1 if after == "(" else w.partner.get(i + 1, i) + 1
            args = w.split(opening) if w[opening] == "(" else []
            if before == ".":
                self._member_call(i, opening, args)
            else:
                self._plain_call(i, args)
        elif before != "." and after not in (".", "=") and word not in self.locals and not (
                after == ":" and before in ("{", ",")):
            pointer = self.facts.lookup(self.fn.contract, word, None)  # maybe called later on
            if pointer:
                self.fn.steps.append((i, pointer))
        if before == ".":
            root = w[i - 2] if w[i - 3] != "." else ""
            if root == "block" and word in _BLOCK_VALUES:
                self._add(i, _BLOCK_VALUES[word], f"`block.{word}`")
            elif root == "tx" and word == "origin":
                self._add(i, "tx_origin", "`tx.origin`")
                self._caller(i - 2, i)
            elif root == "msg" and word == "sender":
                self._caller(i - 2, i)
        elif word == "now" and word not in self.locals:
            self._add(i, "time", "`now`")
        elif word == "_msgSender" and after == "(":
            self._caller(i, w.partner.get(i + 1, i + 1))

    def _in_var_tuple(self, i: int) -> bool:
        first = self.w.start[i]
        return self.w[first] == "var" and self.w[first + 1] == "(" and i < self.w.partner.get(first + 1, 0)

    def _declaration(self, i: int) -> None:
        w = self.w
        location = w[i - 1] if w[i - 1] in _LOCATIONS else ""
        before = i - 1 if not location and w[i - 1] != "payable" else i - 2
        type_ = w[w.chain[before]] if before >= 0 else ""
        self.locals[w[i]] = (type_ + ("[]" if w[before] == "]" else ""), location)
        storage = w[before] in self.facts.structs or w[before] == "]"
        if w[i + 1] == ";" and self.old and storage and location in ("", "storage"):
            self._add(i, "wild", w.statement(i), "a storage pointer without a value")

    def _local_storage(self, name: str) -> bool:
        """Can writing to a part of this local variable write state?"""
        type_, location = self.locals[name]
        return location == "storage" or (not location and self.old and not _ELEMENTARY.match(type_))

    def _assignment(self, i: int) -> None:
        w = self.w
        before = w[i - 1]
        if w[i] == "delete" or (w[i] in ("++", "--") and before not in (")", "]") and not is_name(before)):
            self._write(i, i + 1, w.chain_end(i + 1))
        elif before == ")" and w.chain[i - 1] == w.partner.get(i - 1):  # (a, b) = f()
            for first, last in w.split(w.partner[i - 1]):
                if first <= last:
                    self._write(i, w.chain[last], last)
        else:
            self._write(i, w.chain[i - 1], i - 1)

    def _write(self, i: int, first: int, last: int) -> None:
        w, root = self.w, self.w[first]
        end = w.end[i]  # x = f() writes x after f ran
        if first == last and root in self.locals:
            return
        if root in self.locals:
            if self._local_storage(root):
                self._add(i, "write", w.quote(first, last), "through a storage reference", effective=end)
            return
        plain = is_name(root) and w[first + 1] != "("
        self._add(i, "write", quoted(root) if plain else w.quote(first, last), effective=end)
        # before 0.6 `length` could be set, and an array as long as storage reaches every slot
        if w[last] == "length" and w[last - 1] == "." and self.facts.can_be_below(0, 6) and (
                w[i] in ("--", "-=") or (w[i] == "=" and not w[i + 1].isdigit())):
            self._add(i, "wild", w.statement(i), "sets the length of an array")

    def _plain_call(self, i: int, args: list[tuple[int, int]]) -> None:
        w, name, before = self.w, self.w[i], self.w[i - 1]
        if before == "new":
            self._add(i, "create", w.quote(i - 1, i))
        elif name in ("selfdestruct", "suicide"):
            self._add(i, "selfdestruct", f"`{name}`")
        elif name in self.locals:
            self._add(i, "unknown", quoted(name + "()"), "a function pointer")
        elif before not in ("emit", "revert") and name not in _BUILTINS and not _ELEMENTARY.match(name):
            by_name = len(args) == 1 and w[args[0][0]] == "{"  # f({to: a, value: b})
            targets = self.facts.lookup(self.fn.contract, name, None if by_name else len(args))
            if targets:
                self._follow(i, targets)
            elif name not in self.facts.other_names and self.facts.contract(name, self.fn.file) is None:
                self._add(i, "unknown", quoted(name + "()"), "no code for it found")

    def _member_call(self, i: int, opening: int, args: list[tuple[int, int]]) -> None:
        w, facts, name = self.w, self.facts, self.w[i]
        first, end = w.chain[i], w.partner.get(opening, opening)
        with_value = w[i + 1] == "{" and "value" in w.words[i + 2:min(opening, i + 40)]
        if name in ("value", "gas"):  # x.f.value(v).gas(g)(args), the form before 0.7
            option = self._option(i)
            if option == "uncalled":
                self._add(i, "uncalled", w.quote(first, w.chain_end(i)), "the last () is missing")
            if option in ("later", "uncalled"):
                return
            if option:
                i, name, end, args = i - 2, w[i - 2], w.chain_end(i), []
                with_value = "value" in w.words[i:end]
        last = i - 2  # of the receiver
        receiver = w[first] if first == last else ""
        if receiver in _SOURCES or w[first] == "type" or w[first - 1] in ("emit", "revert"):
            return
        if receiver == "super":
            return self._follow_or_not(i, first, facts.lookup(self.fn.contract, name, len(args), how="super"))
        type_ = self._type(first, last)
        if receiver and type_ is None:
            named = facts.contract(receiver, self.fn.file)
            if name in facts.other_names or receiver in facts.other_names:
                return  # Lib.Struct(x) or Price.wrap(x)
            if named and (named.info.kind == "library" or named in self.fn.contract.lineage):
                return self._follow_or_not(i, first, facts.lookup(named, name, len(args), how="exact"))
        to_contract = type_ is not None and facts.contract(type_, self.fn.file) is not None
        if name in ("push", "pop") and len(args) < 2 and not to_contract:
            return self._write(i, first, last)
        low_level = name in _LOW_LEVEL or (name in ("transfer", "send") and len(args) == 1)
        if not low_level and self._library_call(i, first, len(args), type_, to_contract):
            return
        if receiver and type_ is None and not low_level and receiver != "this":
            self._add(i, "unknown", w.quote(first, i), f"{quoted(receiver)} isn't declared in the loaded files")
            return
        self._outside_call(i, first, end, len(args), low_level, with_value)
        if receiver == "this":
            self._follow_or_not(i, first, facts.lookup(self.fn.contract, name, len(args)))

    def _follow_or_not(self, i: int, first: int, targets: list[FunctionFacts]) -> None:
        if targets:
            self._follow(i, targets)
        else:
            self._add(i, "unknown", self.w.quote(first, i), "no code for it found")

    def _option(self, i: int) -> str:
        """Is .value(...) or .gas(...) here an option of the call before it? "later", "called", "uncalled" or ""."""
        w = self.w
        if w[i - 2] == ")" and w[w.partner.get(i - 2, 0) - 1] in ("value", "gas") and (
                w[w.partner[i - 2] - 2] == "."):
            return "later"
        if not is_name(w[i - 2]) or w[i - 3] != ".":
            return ""
        end = w.partner.get(i + 1, i + 1)
        while w[end + 1] == "." and w[end + 2] in ("value", "gas") and w[end + 3] == "(":
            end = w.partner.get(end + 3, end + 3)
        return "called" if w[end + 1] == "(" else "uncalled" if w[i - 2] in _LOW_LEVEL else ""

    def _type(self, first: int, last: int) -> str | None:
        """The type of a receiver, if it is a variable or a conversion like IToken(x)."""
        w, name = self.w, self.w[first]
        if first == last:
            return self.locals[name][0] if name in self.locals else self.facts.variable_type(self.fn.contract, name)
        converted = w[first + 1] == "(" and w.partner.get(first + 1) == last
        return name if converted and self.facts.contract(name, self.fn.file) else None

    def _library_call(self, i: int, first: int, nargs: int, type_: str | None, to_contract: bool) -> bool:
        """Follow x.f() into a library that is attached with `using`. False if it's an ordinary call."""
        targets = [f for x in self.fn.contract.libraries if x for f in x.functions.get((self.w[i], False), ())
                   if f.info.body_span and len(f.info.params) == nargs + 1
                   and not (to_contract and _ELEMENTARY.match(f.info.params[0].type)
                            and f.info.params[0].type != "address")]
        if targets:
            self._follow(i, targets)
            return True
        if to_contract or None not in self.fn.contract.libraries:
            return False
        self._add(i, "unknown", self.w.quote(first, i), "maybe from a library that isn't loaded")
        return True

    def _outside_call(self, i: int, first: int, end: int, nargs: int, low_level: bool, with_value: bool) -> None:
        w, name, known = self.w, self.w[i], (self.w[i], nargs)
        what = w.quote(first, i)
        to_address = low_level and name in ("transfer", "send")
        view = name == "staticcall" or (not low_level and not with_value and known in self.facts.read_only)
        self._add(i, "view_call" if view else "call", what, "2300 gas" if to_address else "view" if view else "")
        if name in ("delegatecall", "callcode"):
            self._add(i, "delegatecall", what)
            self._add(i, "wild", what)
        if with_value or to_address:
            self._add(i, "ether", what)
        elif name in ("transfer", "transferFrom", "safeTransfer", "safeTransferFrom"):
            self._add(i, "token", what)
        alone = w[first - 1] in (";", "{", "}", ")", "else", "do") and w[end + 1] == ";"
        if alone and (name != "transfer" if low_level else known in self.facts.returning):
            self._add(i, "ignored", what)

    def _math(self, i: int) -> None:
        w, before = self.w, self.w[i - 1]
        if w[i] in ("+", "-") and not (is_name(before) or before in (")", "]") or before[:1].isdigit()
                                       or before in _UNITS):
            return  # a sign, not an operation
        if (before[:1].isdigit() or before in _UNITS) and w[i + 1][:1].isdigit():
            return
        counter = i < self.loop_header and w[i] in ("++", "--", "+=", "-=")
        self._add(i, "math", w.statement(i), "loop counter" if counter else "")

    def _caller(self, first: int, last: int) -> None:
        """msg.sender stands here. Note it unless it is only where something goes or what gets stored."""
        w = self.w
        if self.fn.name == "_msgSender":
            return  # what matters is how its callers use it
        while w[first - 1] == "(" and w[last + 1] == ")":  # payable(msg.sender)
            cast = w[first - 2] in ("payable", "address") or bool(_ELEMENTARY.match(w[first - 2]))
            if not cast and is_name(w[first - 2]):
                break
            first, last = first - 1 - cast, last + 1
        before, after = w[first - 1], w[last + 1]
        start, condition = self._condition(first)
        stored = before == "=" and after == ";" and w[w.chain[first - 2]] not in self.locals
        if (stored or (after == "." and w[last + 2] in ("transfer", "send", "call"))
                or w[start] in ("emit", "revert")
                or (w[start] in self.facts.other_names and not self.facts.lookup(self.fn.contract, w[start], None))
                or (before == "(" and w[first - 2] in ("selfdestruct", "suicide", "transfer", "safeTransfer"))):
            return
        if condition:
            begin, end = condition
            verb = self._verb(start) if self._always_runs(first) else ""
            self._add(first, "caller", w.quote(begin, end, MAX_CONDITION), verb or "tests")
        else:
            compared = "==" in (before, after) or "!=" in (before, after)
            self._add(first, "caller", w.statement(first, MAX_CONDITION if compared else 60),
                      "compares" if compared else "")

    def _condition(self, i: int) -> tuple[int, tuple[int, int] | None]:
        """Where the statement with the word i starts, behind any `if (..)` before it, and the first and last word of
        the condition that i is part of."""
        w = self.w
        first = self.loop_header + 1 if w.start[i] <= self.loop_header < i else w.start[i]
        start = self.skipped.get(first, first)
        while w[start] in ("if", "while", "else", "do"):
            self.facts.clock.tick()
            closing = w.partner.get(start + 1, start + 1) if w[start + 1] == "(" else start
            if i < closing:
                return start, (start + 2, closing - 1)
            start = self.skipped[first] = closing + 1
        if w[start] in ("require", "assert") and w[start + 1] == "(":
            if start not in self.required:
                self.required[start] = (w.split(start + 1) or [(0, 0)])[0]  # without the error message
            begin, end = self.required[start]
            return start, (begin, end) if begin <= i <= end else None
        return start, None

    def _verb(self, start: int) -> str:
        """What the condition of the require or if at `start` does for the rest of the function. "" if it may not cover
        that, or if we can't tell."""
        w = self.w
        if w[start] in ("require", "assert"):
            return "requires"
        if w[start] != "if":
            return ""
        body = w.partner.get(start + 1, start) + 1
        leaves, after = self._leaves(body)
        if leaves:
            return f"{leaves} if"
        if w[after] == "else" and self._leaves(after + 1)[0] == "stops":
            return "requires"
        inside = range(body, after)
        return "only goes on if" if any(w[k] == "_" and w[k + 1] == ";" for k in inside) else ""

    def _leaves(self, i: int) -> tuple[str, int]:
        """How the statement or block at i ends, and where the next one starts."""
        w = self.w
        if i >= len(w):
            return "", i
        end = w.partner.get(i, i) if w[i] == "{" else w.end[i]
        last = w[w.start[end - 1]] if w[i] == "{" else w[i]
        return "stops" if last in ("revert", "throw") else "returns" if last == "return" else "", end + 1

    def _assembly(self, i: int) -> None:
        self._add(i, "assembly", "assembly")
        self.returned = self.returned or bool({"return", "stop"} & self.w.assembly[i])
        for word in sorted(self.w.assembly[i] & _IN_ASSEMBLY.keys()):
            for kind in _IN_ASSEMBLY[word]:
                self._add(i, kind, f"`{word}` in assembly")


def facts_for(ws) -> CodeFacts:
    """The facts of a ContractWorkspace. Read once; if that fails it is kept as well, so nobody waits twice."""
    from .static_cache import _import_with_two_targets  # it needs the workspace, which needs this module

    with ws.facts_lock:
        if ws.facts is None:
            missing = [*ws.unresolved_imports, *(["an import with two candidates"] * _import_with_two_targets(ws))]
            try:
                ws.facts = CodeFacts(ws.files, missing, ws.stop, TIME_LIMIT)
            except GaveUp as exc:
                ws.facts = exc
    if isinstance(ws.facts, GaveUp):
        raise ws.facts
    return ws.facts
