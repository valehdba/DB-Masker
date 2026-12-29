"""Find and replace values inside JSON and XML text.

Values are rewritten where they stand: everything else (key order, number
precision, whitespace, namespaces, comments) stays exactly as it was.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from xml.parsers import expat
from xml.sax.saxutils import escape

from dbmasker.detect import validators as v
from dbmasker.errors import InputError


class DocumentError(InputError):
    """The text is not a well formed document of the expected format."""


@dataclass
class Leaf:
    path: str  # /customer/emails/*  or  /root/person/@id
    value: str
    kind: str  # string | number | comment
    start: int
    end: int
    encode: Callable[[str | None], str]


_JSON_TOKEN = re.compile(
    r'(?P<string>"(?:[^"\\]|\\.)*")|(?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)'
    r"|(?P<literal>true|false|null)|(?P<punct>[{}\[\]:,])|(?P<space>\s+)"
)
_XML_TOKEN = re.compile(
    r"(?P<comment><!--.*?-->)|(?P<cdata><!\[CDATA\[.*?\]\]>)|(?P<pi><\?.*?\?>)"
    r"|(?P<doctype><!DOCTYPE(?:[^\[>]|\[[^\]]*\])*>)"
    r"|(?P<end></[^>]*>)|(?P<start><(?:[^>\"']|\"[^\"]*\"|'[^']*')*>)|(?P<text>[^<]+)",
    re.DOTALL,
)
_XML_ATTR = re.compile(r"""([^\s=/<>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _segment(name: str) -> str:
    """Keys that are data themselves (addresses, numbers) become a wildcard, so paths never carry values."""
    if v.EMAIL_RE.search(name) or sum(c.isdigit() for c in name) >= 5:
        return "*"
    return name.replace("~", "~0").replace("/", "~1")


def detect_format(text: str) -> str | None:
    head = text.lstrip("\ufeff \t\r\n")[:1]
    try:
        if head in ("{", "["):
            _check_json(text)
            return "json"
        if head == "<":
            _check_xml(text)
            return "xml"
    except DocumentError:
        pass
    return None


def _check_json(text: str) -> None:
    try:
        json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError) as exc:
        raise DocumentError("not valid JSON") from exc


def _check_xml(text: str) -> None:
    if "<!ENTITY" in text:
        raise DocumentError("XML with entity declarations is not supported")
    # a fragment (several top elements) is legal in database XML columns
    body = re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", "", text)
    body = re.sub(r"<!DOCTYPE(?:[^\[>]|\[[^\]]*\])*>", "", body)
    parser = expat.ParserCreate()
    try:
        parser.Parse(f"<dbmasker-root>{body}</dbmasker-root>", True)
    except (expat.ExpatError, ValueError) as exc:
        raise DocumentError("not well formed XML") from exc


def _json_string(new: str | None) -> str:
    return "null" if new is None else json.dumps(new, ensure_ascii=False)


def _json_number(new: str | None) -> str:
    return "null" if new is None else new


def _json_leaves(text: str) -> Iterator[Leaf]:
    _check_json(text)
    stack: list[list] = []  # [is_object, current key, expecting a key]
    for match in _JSON_TOKEN.finditer(text):
        kind, token = match.lastgroup, match.group()
        if kind == "space":
            continue
        top = stack[-1] if stack else None
        if kind == "punct":
            if token in "{[":
                stack.append([token == "{", "*", token == "{"])
            elif token in "}]":
                stack.pop()
            elif token == ",":
                top[2] = top[0]
            elif token == ":":
                top[2] = False
            continue
        if top is not None and top[2]:
            top[1] = _segment(json.loads(token))
            continue
        if kind == "literal":
            continue
        path = "/" + "/".join(frame[1] for frame in stack)
        if kind == "string":
            yield Leaf(path, json.loads(token), "string", match.start(), match.end(), _json_string)
        else:
            yield Leaf(path, token, "number", match.start(), match.end(), _json_number)


def _xml_text(new: str | None) -> str:
    return escape(new or "")


def _xml_attribute(new: str | None) -> str:
    return escape(new or "", {'"': "&quot;", "'": "&apos;"})


def _xml_cdata(new: str | None) -> str:
    return (new or "").replace("]]>", "]]]]><![CDATA[>")


def _xml_comment(new: str | None) -> str:
    return re.sub("-{2,}", "-", new or "")


def _xml_leaves(text: str) -> Iterator[Leaf]:
    _check_xml(text)
    stack: list[str] = []
    for match in _XML_TOKEN.finditer(text):
        kind, token, start = match.lastgroup, match.group(), match.start()
        path = "/" + "/".join(stack)
        if kind == "start":
            name = _segment(re.match(r"<\s*([^\s/>]+)", token).group(1))
            here = "/" + "/".join([*stack, name])
            for attr in _XML_ATTR.finditer(token):
                if attr.group(1) == "xmlns" or attr.group(1).startswith("xmlns:"):
                    continue
                group = 2 if attr.group(2) is not None else 3
                yield Leaf(f"{here}/@{_segment(attr.group(1))}", html.unescape(attr.group(group)), "string",
                           start + attr.start(group), start + attr.end(group), _xml_attribute)
            if not token.endswith("/>"):
                stack.append(name)
        elif kind == "end":
            if stack:
                stack.pop()
        elif kind == "text" and token.strip():
            lead = len(token) - len(token.lstrip())
            core = token.strip()
            yield Leaf(path, html.unescape(core), "string", start + lead, start + lead + len(core), _xml_text)
        elif kind == "cdata":
            yield Leaf(path, token[9:-3], "string", start + 9, match.end() - 3, _xml_cdata)
        elif kind == "comment":
            yield Leaf("/#comment", token[4:-3], "comment", start + 4, match.end() - 3, _xml_comment)


def leaves(text: str, fmt: str = "auto") -> list[Leaf]:
    if fmt == "auto":
        head = text.lstrip("\ufeff \t\r\n")[:1]
        fmt = "xml" if head == "<" else "json"
    return list(_json_leaves(text) if fmt == "json" else _xml_leaves(text))


def rewrite(text: str, changes: list[tuple[Leaf, str | None]]) -> str:
    out, position = [], 0
    for leaf, new in sorted(changes, key=lambda c: c[0].start):
        out += [text[position : leaf.start], leaf.encode(new)]
        position = leaf.end
    out.append(text[position:])
    return "".join(out)


def leaf_name(path: str) -> tuple[str, str]:
    """``(name, parent)`` for name based detection, ignoring array wildcards and XML prefixes."""
    parts = [p.lstrip("@").split(":")[-1] for p in path.split("/") if p and p != "*"]
    return (parts[-1] if parts else ""), (parts[-2] if len(parts) > 1 else "")
