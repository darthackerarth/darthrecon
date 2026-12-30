"""Canonical DNS names and explicit allowlists."""

import re
from dataclasses import dataclass

from darthrecon.files import InputError, fields, items

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def hostname(value: object) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 254:
        raise InputError("expected an ASCII DNS name (use IDNA A-labels)")
    name = value.removesuffix(".").lower()
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or not any(character.isalpha() for character in labels[-1])
        or any(_LABEL.fullmatch(label) is None for label in labels)
    ):
        raise InputError("invalid DNS name")
    return name


@dataclass(frozen=True, slots=True)
class Scope:
    exact: frozenset[str]
    subtrees: frozenset[str]

    @classmethod
    def parse(cls, raw: object) -> "Scope":
        value = fields(raw, {"exact", "subtrees"})
        scope = cls(
            frozenset(map(hostname, items(value["exact"], 10_000))),
            frozenset(map(hostname, items(value["subtrees"], 10_000))),
        )
        if not (scope.exact or scope.subtrees):
            raise InputError("scope must contain at least one DNS name")
        return scope

    def contains(self, name: str) -> bool:
        if name in self.exact or name in self.subtrees:
            return True
        _, separator, parent = name.partition(".")
        while separator:
            if parent in self.subtrees:
                return True
            _, separator, parent = parent.partition(".")
        return False

    def document(self) -> dict[str, list[str]]:
        return {"exact": sorted(self.exact), "subtrees": sorted(self.subtrees)}
