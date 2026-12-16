"""Bounded-buffer operations used by the Lean source policy scanners.

Offsets refer to UTF-8 bytes. Only returned imports and diagnostics retain source
text. Temporary streams contain intermediate text and are closed by their caller.
"""

from __future__ import annotations

import codecs
import io
import re
import tempfile
import unicodedata
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

CHUNK_CHARS = 64 * 1024
DIAGNOSTIC_CHARS = 128 * 1024
SPACE_RE = re.compile(r"\s+")
DIGITS_RE = re.compile(r"\d+")
WORD_RE = re.compile(r"\w")
LF_RE = re.compile(r"\n")
LINE_BREAK_RE = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
ASCII_MODULE_RE = re.compile(r"[A-Za-z0-9_.]+")
NONSPACE_RE = re.compile(r"\S+")
HORIZONTAL_SPACE_RE = re.compile(r"[^\S\n\r\v\f\x1c-\x1e\x85\u2028\u2029]+")
COMMENT_OPEN_RE = re.compile(r"--|/-")
COMMENT_BODY_RE = re.compile(r"/-|-/")
ATTRIBUTE_OPEN_RE = re.compile(r"@\[")
ATTRIBUTE_END_RE = re.compile(r"\]")
TACTIC_START_RE = re.compile(r"\b(?:interval_cases|fin_cases)\b")
TACTIC_EVENT_RE = re.compile(r"\b(?:interval_cases|fin_cases)\b|;")
IMPORT_PREFIX_RE = re.compile(r"^\s*(?:public\s+)?import\b")


class _MemoryReader(io.RawIOBase):
    """Give TextIOWrapper a seekable view without copying the caller's bytes."""

    def __init__(self, data: bytes | bytearray) -> None:
        self.data = memoryview(data)
        self.position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_CUR:
            offset += self.position
        elif whence == io.SEEK_END:
            offset += len(self.data)
        if offset < 0:
            raise ValueError("negative seek position")
        self.position = offset
        return offset

    def readinto(self, target: bytearray) -> int:
        size = min(len(target), max(0, len(self.data) - self.position))
        target[:size] = self.data[self.position:self.position + size]
        self.position += size
        return size

    def close(self) -> None:
        self.data.release()
        super().close()


@dataclass(frozen=True)
class Position:
    byte: int
    line: int = 1
    previous: str = ""
    character: int = 0


class Cursor:
    """Seekable UTF-8 cursor with a fixed-size decoded window.

    search() is for patterns with at most 64 characters of lookaround and match
    text. Unbounded repetitions are consumed explicitly with skip(). A retained
    preceding character supplies the original Unicode word/line boundary.
    """

    def __init__(self, stream: TextIO, start: Position = Position(0), end: Position | None = None) -> None:
        self.stream = stream
        self.end_byte = end.byte if end is not None else None
        self.restore(start)

    def mark(self) -> Position:
        return Position(self.byte, self.line, self.previous, self.character)

    def restore(self, position: Position) -> None:
        self.stream.seek(position.byte)
        self.byte = position.byte
        self.line = position.line
        self.previous = position.previous
        self.character = position.character
        self.buffer = position.previous
        self.index = len(self.buffer)
        self.eof = False

    def _fill(self) -> None:
        prefix = self.previous
        self.buffer = prefix + self.buffer[self.index:]
        self.index = len(prefix)
        read_size = CHUNK_CHARS
        if self.end_byte is not None:
            read_size = min(read_size, max(0, self.end_byte - self.byte))
        chunk = self.stream.read(read_size)
        self.buffer += chunk
        self.eof = not chunk
        if self.end_byte is not None:
            remaining = self.end_byte - self.byte
            unread = self.buffer[self.index:].encode("utf-8")
            if len(unread) >= remaining:
                self.buffer = prefix + unread[:remaining].decode("utf-8")
                self.eof = True

    def peek(self, size: int = 1) -> str:
        while len(self.buffer) - self.index < size and not self.eof:
            self._fill()
        return self.buffer[self.index:self.index + size]

    def advance(self, count: int, sink: TextIO | None = None, *, newlines: bool = False) -> None:
        while count:
            if self.index == len(self.buffer):
                self._fill()
            size = min(count, len(self.buffer) - self.index)
            if not size:
                raise EOFError("source cursor moved past EOF")
            text = self.buffer[self.index:self.index + size]
            line_count = text.count("\n")
            if sink is not None:
                sink.write("\n" * line_count if newlines else text)
            self.byte += len(text.encode("utf-8"))
            self.line += line_count
            self.previous = text[-1]
            self.index += size
            self.character += size
            count -= size

    def literal(self, text: str) -> bool:
        if self.peek(len(text)) != text:
            return False
        self.advance(len(text))
        return True

    def search(self, pattern: re.Pattern[str], sink: TextIO | None = None,
               *, newlines: bool = False) -> re.Match[str] | None:
        while True:
            self.peek(128)
            match = pattern.search(self.buffer, self.index)
            safe_end = len(self.buffer) if self.eof else len(self.buffer) - 64
            if match is not None and (self.eof or match.start() < safe_end):
                self.advance(match.start() - self.index, sink, newlines=newlines)
                return match
            if self.eof:
                self.advance(len(self.buffer) - self.index, sink, newlines=newlines)
                return None
            # Retain every possible start in the suffix. A match can end inside
            # that suffix while its start already has enough lookahead.
            self.advance(max(0, safe_end - self.index), sink, newlines=newlines)
            self._fill()

    def skip(self, pattern: re.Pattern[str]) -> int:
        count = 0
        while self.peek():
            match = pattern.match(self.buffer, self.index)
            if match is None:
                break
            size = match.end() - self.index
            self.advance(size)
            count += size
            if self.index < len(self.buffer):
                break
        return count

    def excerpt(self, start: Position, end: Position, *, limit: int | None = DIAGNOSTIC_CHARS) -> str:
        """Read a result span. Imports can request the complete returned name."""
        cached = self.cached_text(start, end)
        if cached is not None:
            if limit is not None and len(cached) > limit:
                return cached[:limit] + "… [diagnostic truncated]"
            return cached
        current = self.mark()
        self.stream.seek(start.byte)
        size = end.byte - start.byte
        if limit is not None:
            size = min(size, 4 * (limit + 1))
        raw = self.stream.buffer.read(size)
        text = raw.decode("utf-8", errors="ignore")
        truncated = limit is not None and (len(text) > limit or start.byte + size < end.byte)
        if truncated:
            text = text[:limit] + "… [diagnostic truncated]"
        self.restore(current)
        return text

    def cached_text(self, start: Position, end: Position) -> str | None:
        base = self.character - self.index
        first = start.character - base
        last = end.character - base
        if 0 <= first <= last <= len(self.buffer):
            return self.buffer[first:last]
        return None


@dataclass
class SourceFacts:
    size: int = 0
    nul: bool = False
    bom: bool = False
    cr: bool = False
    invisible: bool = False
    double_quote: bool = False
    guillemet: bool = False
    invalid_utf8: str | None = None


class LeanSource:
    def __init__(self, content: bytes | bytearray | Path) -> None:
        self.content = content

    def __enter__(self) -> LeanSource:
        raw = self.content.open("rb") if isinstance(self.content, Path) else io.BufferedReader(_MemoryReader(self.content))
        self.text = io.TextIOWrapper(raw, encoding="utf-8", newline="")
        return self

    def __exit__(self, *args: object) -> None:
        self.text.close()

    def inspect(self, invisible: re.Pattern[str]) -> SourceFacts:
        raw = self.text.buffer
        raw.seek(0)
        decoder = codecs.getincrementaldecoder("utf-8")()
        facts = SourceFacts()
        while True:
            chunk = raw.read(CHUNK_CHARS)
            if facts.size == 0:
                facts.bom = chunk.startswith(b"\xef\xbb\xbf")
            facts.nul |= b"\x00" in chunk
            if facts.invalid_utf8 is None:
                pending = len(decoder.getstate()[0])
                try:
                    text = decoder.decode(chunk, final=not chunk)
                except UnicodeDecodeError as exc:
                    start = facts.size - pending + exc.start
                    end = facts.size - pending + exc.end
                    if end == start + 1:
                        location = f"byte 0x{exc.object[exc.start]:02x} in position {start}"
                    else:
                        location = f"bytes in position {start}-{end - 1}"
                    facts.invalid_utf8 = f"'utf-8' codec can't decode {location}: {exc.reason}"
                else:
                    facts.cr |= "\r" in text
                    facts.invisible |= invisible.search(text) is not None
                    facts.double_quote |= '"' in text
                    facts.guillemet |= "«" in text or "»" in text
            facts.size += len(chunk)
            if not chunk:
                break
        self.text.seek(0)
        return facts


def temporary_text(content: bytes | bytearray | Path) -> TextIO:
    directory = content.parent if isinstance(content, Path) else None
    return tempfile.TemporaryFile(mode="w+t", encoding="utf-8", newline="", dir=directory)


def strip_comments(stream: TextIO, sink: TextIO, start: Position = Position(0)) -> None:
    cursor = Cursor(stream, start)
    while cursor.search(COMMENT_OPEN_RE, sink) is not None:
        marker = cursor.peek(2)
        cursor.advance(2)
        if marker == "--":
            cursor.search(LF_RE)
            continue
        depth = 1
        while depth:
            if cursor.search(COMMENT_BODY_RE, sink, newlines=True) is None:
                break
            marker = cursor.peek(2)
            cursor.advance(2)
            if marker == "/-":
                depth += 1
            else:
                depth -= 1
                if not depth:
                    sink.write(" ")
    sink.flush()
    sink.seek(0)


def line_spans(cursor: Cursor, *, splitlines: bool = False):
    """Yield start/end/next positions without retaining a complete source line."""
    separator = LINE_BREAK_RE if splitlines else LF_RE
    number = 1
    while cursor.peek():
        start = cursor.mark()
        match = cursor.search(separator)
        end = cursor.mark()
        if match is not None:
            cursor.advance(len(match.group(0)))
        following = cursor.mark()
        yield number, start, end, following
        number += 1


def parse_import_line(cursor: Cursor, start: Position, end: Position, pattern: re.Pattern[str],
                      *, strict: bool = False) -> tuple[str, str | None]:
    """Return an empty/module/import/body classification and an import name."""
    cached = cursor.cached_text(start, end)
    if cached is not None:
        stripped = cached if strict else cached.strip()
        if not stripped:
            return "empty", None
        if stripped == "module":
            return "module", None
        if match := pattern.match(cached):
            return "import", match.group(1)
        return ("malformed" if IMPORT_PREFIX_RE.match(cached) else "body"), None
    following = cursor.mark()
    try:
        return _parse_long_import_line(Cursor(cursor.stream, start, end), end, strict=strict)
    finally:
        cursor.restore(following)


def _parse_long_import_line(cursor: Cursor, end: Position,
                            *, strict: bool) -> tuple[str, str | None]:
    if not strict:
        cursor.skip(SPACE_RE)
    if cursor.byte >= end.byte:
        return "empty", None
    token_start = cursor.mark()
    if cursor.literal("module"):
        if not strict:
            cursor.skip(SPACE_RE)
        if cursor.byte >= end.byte:
            return "module", None
    cursor.restore(token_start)
    if cursor.literal("public"):
        if strict:
            separator_ok = cursor.literal(" ")
        else:
            separator_ok = bool(cursor.skip(SPACE_RE))
        if not separator_ok:
            return "body", None
    if not cursor.literal("import"):
        return "body", None
    boundary = cursor.peek()
    import_word = not boundary or WORD_RE.fullmatch(boundary) is None
    if strict:
        separator_ok = cursor.literal(" ")
    else:
        separator_ok = bool(cursor.skip(SPACE_RE))
    if not separator_ok:
        return ("malformed" if import_word else "body"), None
    name_start = cursor.mark()
    cursor.skip(ASCII_MODULE_RE)
    name_end = cursor.mark()
    if name_start.byte == name_end.byte:
        return "malformed", None
    if not strict:
        cursor.skip(SPACE_RE)
    if cursor.byte < end.byte:
        return "malformed", None
    return "import", cursor.excerpt(name_start, name_end, limit=None)


def read_header_imports(stream: TextIO) -> list[str]:
    """Trusted header API matching parse_imports_fast, stopping at the first body line."""
    cursor = Cursor(stream)
    imports: list[str] = []
    module_header = False
    while cursor.peek():
        cursor.skip(SPACE_RE)
        if cursor.literal("module"):
            cursor.skip(HORIZONTAL_SPACE_RE)
            if (not cursor.peek() or LINE_BREAK_RE.match(cursor.peek(2))) and not module_header and not imports:
                module_header = True
                continue
            break
        cursor.literal("public ")
        if not cursor.literal("import "):
            break
        cursor.skip(HORIZONTAL_SPACE_RE)
        name_start = cursor.mark()
        if not cursor.skip(NONSPACE_RE):
            break
        imports.append(cursor.excerpt(name_start, cursor.mark(), limit=None))
        line_break = cursor.search(LINE_BREAK_RE)
        if line_break is None:
            break
        cursor.advance(len(line_break.group(0)))
    return imports


def leading_lines(cursor: Cursor):
    """Yield a multiline-regexp start and first non-whitespace position.

    Python's ^\\s* can include preceding blank lines, which affects CI line
    diagnostics. The next iteration resumes immediately after the command line.
    """
    while cursor.peek():
        start = cursor.mark()
        cursor.skip(SPACE_RE)
        token = cursor.mark()
        if not cursor.peek():
            break
        yield start, token
        if cursor.byte != token.byte:
            cursor.restore(token)
        if cursor.search(LF_RE) is None:
            break
        cursor.advance(1)


@dataclass(frozen=True)
class Option:
    name: str
    value: int | None
    display: str


def match_option(cursor: Cursor, names: tuple[str, ...]) -> Option | None:
    """Match the Web allowed-option expression, including unbounded Unicode whitespace/digits."""
    if not cursor.literal("set_option") or not cursor.skip(SPACE_RE):
        return None
    name = next((name for name in names if cursor.peek(len(name)) == name), None)
    if name is None:
        return None
    cursor.advance(len(name))
    if not cursor.skip(SPACE_RE):
        return None
    digits_start = cursor.mark()
    value = 0
    digit_count = 0
    while cursor.peek():
        match = DIGITS_RE.match(cursor.buffer, cursor.index)
        if match is None:
            break
        digits = match.group(0)
        digit_count += len(digits)
        if value is not None:
            if value == 0:
                zeros = "".join(ch for ch in set(digits) if unicodedata.decimal(ch) == 0)
                digits = digits.lstrip(zeros)
            if len(digits) > 20:
                value = None
            elif digits:
                value = value * 10 ** len(digits) + int(digits)
                if value > 10 ** 20:
                    value = None
        cursor.advance(match.end() - cursor.index)
        if cursor.index < len(cursor.buffer):
            break
    digits_end = cursor.mark()
    if not digit_count or not cursor.skip(SPACE_RE) or not cursor.literal("in"):
        return None
    if cursor.peek() and WORD_RE.fullmatch(cursor.peek()) is not None:
        return None
    if value is not None:
        display = str(value)
    elif digit_count <= 4300:
        display = str(int(cursor.excerpt(digits_start, digits_end, limit=None)))
    else:
        display = cursor.excerpt(digits_start, digits_end, limit=192)
    return Option(name, value, display)


def tactic_bomb_line(stream: TextIO, start: Position = Position(0)) -> int | None:
    cursor = Cursor(stream, start)
    candidates: deque[Position] = deque()
    while (event := cursor.search(TACTIC_EVENT_RE if candidates else TACTIC_START_RE)) is not None:
        while candidates and candidates[0].line < cursor.line - 3:
            candidates.popleft()
        token = event.group(0)
        if token == ";":
            is_combinator = cursor.previous == "<" and cursor.peek(2) == ";>"
            cursor.advance(2 if is_combinator else 1)
            following = cursor.mark()
            if is_combinator and candidates:
                cursor.skip(SPACE_RE)
                if cursor.literal("try"):
                    cursor.skip(SPACE_RE)
                    cursor.literal("(")
                    cursor.skip(SPACE_RE)
                    if cursor.literal("decide"):
                        word_end = not cursor.peek() or WORD_RE.fullmatch(cursor.peek()) is None
                        cursor.skip(SPACE_RE)
                        has_kernel = False
                        if cursor.literal("+"):
                            cursor.skip(SPACE_RE)
                            has_kernel = cursor.literal("kernel")
                        if word_end and not has_kernel:
                            return candidates[0].line
            cursor.restore(following)
            candidates.clear()
        else:
            if not candidates or candidates[-1].line != cursor.line:
                candidates.append(cursor.mark())
            cursor.advance(len(token))
    return None
