"""Text edits on a list of items written in a larger text.

Both the options of a `Rule` and the suboptions of a `NestedRuleOption` are
items written in a text, with text between them. A `SpanList` derives the text
with one item inserted, removed or moved, and leaves the text around the other
items as it is.

This module is private; it is used by `suricata_check.utils.rule`.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "Span",
    "SpanList",
]

Span = tuple[int, int]
"""The `(start, end)` of an item in a text."""


def _splice(raw: str, start: int, end: int, text: str) -> str:
    """Returns `raw` with `raw[start:end]` replaced by `text`."""
    return f"{raw[:start]}{text}{raw[end:]}"


@dataclass(frozen=True)
class SpanList:
    """The items written in `raw`, given as the `(start, end)` of each item.

    The text between two items is their separator, and `whole` is the
    `(start, end)` of the text that holds all items, such as the text between
    the parentheses of a rule. The methods do not check their indices: the
    callers do, so that their errors can name the rule or option.

    Text that ends items, such as the `;` after a rule option, is not part of
    the items but of the separators, and the text after the last item, so
    that it stays where it is when items are inserted, removed or moved.
    """

    raw: str
    spans: tuple[Span, ...]
    whole: Span

    def insert(self, index: int, text: str, separator: str) -> str:
        """Returns `raw` with `text` inserted as the item at `index`.

        The item is placed before the item at `index`, followed by
        `separator`, or after the last item, preceded by `separator`, when
        `index` is the number of items. Without items, `text` replaces `whole`.
        """
        if not self.spans:
            return _splice(self.raw, *self.whole, text)

        if index < len(self.spans):
            start = self.spans[index][0]
            return _splice(self.raw, start, start, f"{text}{separator}")

        end = self.spans[-1][1]
        return _splice(self.raw, end, end, f"{separator}{text}")

    def remove(self, index: int) -> str:
        """Returns `raw` without the item at `index`.

        The item is removed together with the separator that follows it, or
        that precedes it for the last item. `whole` is emptied when it is the
        only item.
        """
        spans = self.spans
        if len(spans) == 1:
            return _splice(self.raw, *self.whole, "")

        if index < len(spans) - 1:
            return _splice(self.raw, spans[index][0], spans[index + 1][0], "")

        return _splice(self.raw, spans[index - 1][1], spans[index][1], "")

    def move(self, old_index: int, new_index: int) -> str:
        """Returns `raw` with the item at `old_index` moved to `new_index`.

        The items keep their text, and the separators between them stay where
        they are.
        """
        texts = [self.raw[start:end] for start, end in self.spans]
        texts.insert(new_index, texts.pop(old_index))

        raw = self.raw
        for (start, end), text in reversed(tuple(zip(self.spans, texts, strict=True))):
            raw = _splice(raw, start, end, text)

        return raw
