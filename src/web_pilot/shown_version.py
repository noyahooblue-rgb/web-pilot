"""The last check before a table is read: the page itself says that it is about this version.

However the page was reached, its rows count only while the page writes the whole version of the
order at the place that a person pointed at, and no other version anywhere outside the table. The
text and the rows are taken from the page in one go, so they belong together.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

#: The letters of which a version is made; "B45-hotfix" is one word, and not "B45".
_WORD = "A-Za-z0-9_.-"
#: What a version is called when it is a file.
_FILE_RE = re.compile(
    r"(\.(zip|rar|7z|tar|tgz|gz|bz2|xz|jar|war|ear|sql|exe|txt|md|pdf|docx?|xlsx?|csv|json|xml"
    r"|html?|log|sha256|md5))+",
    re.IGNORECASE,
)

#: All text that the page shows except for some elements, line by line as a person sees it: what is
#: only highlighted inside a line belongs to the line. "blind": something could not be looked into.
LINES_JS = r"""except => {
  const lines = [];
  let line = '', blind = false;
  const end = () => {
    const text = line.replace(/\s+/g, ' ').trim();
    if (/\d/.test(text)) lines.push(text);
    line = '';
  };
  const walk = node => {
    if (node.nodeType === 3) {
      const at = node.parentElement || node.parentNode.host;
      const style = at.ownerDocument.defaultView.getComputedStyle(at);
      if (style.visibility === 'visible') line += node.data;
      return;
    }
    if (node.nodeType !== 1) return;
    if (except.includes(node)) return end();
    if (/^(script|style|noscript|template|select|datalist|textarea)$/i.test(node.tagName)) return;
    const display = node.ownerDocument.defaultView.getComputedStyle(node).display;
    if (display === 'none') return;
    const apart = !/^(inline|contents)$/.test(display) || /^(br|text)$/i.test(node.tagName);
    if (apart) end();
    if (/^i?frame$/i.test(node.tagName)) {
      const box = node.getBoundingClientRect();
      let inside = null;
      try { inside = node.contentDocument; } catch { /* of another website */ }
      end();
      if (inside && inside.documentElement) walk(inside.documentElement);
      else if (box.width > 1 && box.height > 1) blind = true;
      end();
      return;
    }
    if (node.shadowRoot) node.shadowRoot.childNodes.forEach(walk);
    node.childNodes.forEach(walk);
    if (apart) end();
  };
  walk(document.documentElement);
  end();
  return { lines, blind };
}"""


@dataclass(frozen=True)
class Shows:
    """Where the page of a table says which version it is about: at one place, or in a column."""

    input: str
    at: str = ""  # CSS, only for a place outside the table
    text: str = ""  # everything that is written there, with {input.x} for the version
    column: str = ""
    also: tuple[str, ...] = ()  # inputs whose versions the page may name besides

    def as_data(self) -> dict[str, Any]:
        where = {"column": self.column} if self.column else {"at": self.at, "text": self.text}
        return {"input": self.input, **where, "also": list(self.also)}

    def problem(
        self, inputs: Mapping[str, Any], view: Mapping[str, Any], rows: Sequence[Mapping[str, str]]
    ) -> str:
        """Why these rows may be another version's, or ""; never with a text of the page."""
        version = str(inputs.get(self.input, ""))
        if not distinctive(version):
            return "the version is too short to tell it from others"
        if self.column:
            if not all(row.get(self.column) == version for row in rows):
                return "a row of the table is not about this version"
        else:
            spots = view["spots"]
            if len(spots) != 1:
                return f"the place that names the version was found {len(spots)} times"
            if spots[0] != self.text.replace(f"{{input.{self.input}}}", version):
                return "the page does not name exactly this version"
        if view["blind"]:
            return "a part of the page could not be searched for other versions"
        allowed = {name: str(inputs.get(name, "")) for name in (self.input, *self.also)}
        if named_versions(view["lines"], allowed)[1]:
            return "the page names another version, too"
        return ""


def distinctive(value: str) -> bool:
    """Whether a text with this value in it can only mean this version."""
    return len(value) >= 6 and bool(re.search(r"[A-Za-z]", value) and re.search(r"\d", value))


def from_data(data: Mapping[str, Any]) -> Shows:
    return Shows(
        input=str(data["input"]),
        at=str(data.get("at", "")),
        text=str(data.get("text", "")),
        column=str(data.get("column", "")),
        also=tuple(str(name) for name in data.get("also", ())),
    )


def written_as(text: str, versions: Mapping[str, str]) -> tuple[str, str] | None:
    """Which input ``text`` names, and the text with ``{input.x}`` in it.

    None when it does not name one version as a whole word, or has other digits, which may change
    with the order.
    """
    for name, value in versions.items():
        parts = re.split(rf"(?<![{_WORD}]){re.escape(value)}(?![{_WORD}])", text)
        if len(parts) == 2 and not re.search(r"\d", "".join(parts)):
            return name, f"{{input.{name}}}".join(parts)
    return None


def _like(value: str) -> str:
    """A pattern for what is built like this version, with whatever is attached to it."""
    parts = []
    for part in re.findall(r"[A-Za-z]+|\d+|[_.-]|.", value, re.DOTALL):
        if part.isascii() and part.isalpha():
            parts.append("[A-Za-z]+")
        elif part.isascii() and part.isdigit():
            parts.append("[0-9]+")
        else:
            parts.append("[_.-]" if part in "_.-" else re.escape(part))
    # A number may stand right before it on the page, such as the one of its row.
    before = "A-Za-z" if value[:1].isalpha() else "A-Za-z0-9"
    return rf"(?<![{before}]){''.join(parts)}[{_WORD}]*"


def named_versions(lines: Iterable[str], versions: Mapping[str, str]) -> tuple[set[str], list[str]]:
    """The inputs that these lines name, and whatever else looks like one of these versions."""
    known = {value: name for name, value in versions.items() if distinctive(value)}
    found: set[str] = set()
    others: dict[str, None] = {}
    patterns = {_like(value) for value in known}
    for line in lines:
        for pattern in patterns:
            for match in re.finditer(pattern, line):
                word = match.group(0).rstrip("_.-")
                own = [v for v in known if word == v or _is_file_of(word, v)]
                if own:
                    found.add(known[own[0]])
                else:
                    others[word] = None
    return found, list(others)


def _is_file_of(word: str, version: str) -> bool:
    return word.startswith(version) and bool(_FILE_RE.fullmatch(word[len(version) :]))
