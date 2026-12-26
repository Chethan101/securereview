"""Abstract values: what the scanner knows about an expression without running it.

A value is literal text plus "holes", the pieces that are only known at run time.

    "SELECT 1"                    text="SELECT 1"        no holes  -> constant
    user_id                       text=""                one hole  -> unknown
    f"SELECT {user_id}"           text="SELECT {}"       one hole  -> built string

Rules decide what is dangerous. A SQL rule, for example, reports built strings with holes.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

# Keep values small, so that code like `s = s + s` in a loop cannot blow up.
MAX_TEXT = 2000
MAX_HOLES = 20


@dataclass(frozen=True)
class Hole:
    label: str  # the source code of the unknown piece, for messages
    tainted: bool = False  # comes from user input
    source: str = ""  # the user input it came from, when tainted
    shell_quoted: bool = False  # passed through shlex.quote


@dataclass(frozen=True)
class Value:
    text: str = ""
    holes: tuple[Hole, ...] = ()
    built: bool = False  # literal text was combined with something else
    collection: bool = False  # list, tuple, set or dict
    line: int | None = None  # where the string was built

    @property
    def is_constant(self) -> bool:
        return not self.holes

    @property
    def tainted(self) -> bool:
        return any(hole.tainted for hole in self.holes)

    def renamed(self, name: str) -> Value:
        """Describe an unknown value by the variable that holds it."""
        if self.built or len(self.holes) != 1:
            return self
        return replace(self, holes=(replace(self.holes[0], label=name),))


CONSTANT = Value()


def unknown(label: str, *, tainted: bool = False, shell_quoted: bool = False) -> Value:
    source = label if tainted else ""
    return Value(holes=(Hole(label, tainted, source, shell_quoted),))


def _unique(holes: Iterable[Hole]) -> tuple[Hole, ...]:
    return tuple(dict.fromkeys(holes))[:MAX_HOLES]


def concat(values: Iterable[Value], line: int | None = None) -> Value:
    """The value of joining several pieces into one string."""
    values = list(values)
    text = "".join(v.text if v.text or v.is_constant else "{}" for v in values)
    built = any(v.built or v.text for v in values)
    return Value(
        text=text[:MAX_TEXT] if built else "",
        holes=_unique(hole for v in values for hole in v.holes),
        built=built,
        line=line,
    )


def merge(a: Value, b: Value) -> Value:
    """The value of a variable after two branches that may each have set it."""
    if a == b:
        return a
    text = a.text if a.text == b.text else f"{a.text} {b.text}".strip()
    return Value(
        text=text[:MAX_TEXT],
        holes=_unique((*a.holes, *b.holes)),
        # A constant in one branch and an unknown in the other is not a built string.
        built=any(v.built and v.holes for v in (a, b)),
        collection=a.collection and b.collection,
        line=a.line if a.built and a.holes else b.line,
    )
