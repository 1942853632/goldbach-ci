"""Policy v4 static guardrails for archives, bundle limits, Lean syntax, and DAG closure."""

from __future__ import annotations

import gzip
import io
import re
import tarfile
import zlib
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import PurePosixPath
from typing import Any

from .protocol import BundleProfile

LEAN_TOOLCHAIN_LOCKED = "4.36.0"

MAX_SINGLE_FILE_BYTES = 128 * 1024  # 128 KiB hard ceiling per .lean file
MAX_BUNDLE_FILES = 128  # <= 128 .lean files per submission
MAX_BUNDLE_UNCOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MiB total source
MAX_BUNDLE_ARCHIVE_BYTES = 20 * 1024 * 1024  # 20 MiB compressed .tar.gz cap
EXTENDED_BUNDLE_ARCHIVE_BYTES = 24 * 1024 * 1024  # Allow gzip overhead on a 20 MiB tar.
MAX_BUNDLE_DECOMPRESSED_BYTES = 18 * 1024 * 1024
EXTENDED_BUNDLE_DECOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_SUBDIR_DEPTH = 3  # <= 3 subdir levels under entry[:-5]/
MAX_EXTERNAL_CLOSURE = 1024  # <= 1024 transitive external Conjectures.* modules


@dataclass(frozen=True)
class BundleLimits:
    max_files: int | None
    max_file_bytes: int | None
    max_source_bytes: int
    max_decompressed_bytes: int
    max_archive_bytes: int


BUNDLE_LIMITS = {
    BundleProfile.STANDARD: BundleLimits(
        MAX_BUNDLE_FILES,
        MAX_SINGLE_FILE_BYTES,
        MAX_BUNDLE_UNCOMPRESSED_BYTES,
        MAX_BUNDLE_DECOMPRESSED_BYTES,
        MAX_BUNDLE_ARCHIVE_BYTES,
    ),
    BundleProfile.EXTENDED: BundleLimits(
        None,
        MAX_SINGLE_FILE_BYTES,
        EXTENDED_BUNDLE_DECOMPRESSED_BYTES,
        EXTENDED_BUNDLE_DECOMPRESSED_BYTES,
        EXTENDED_BUNDLE_ARCHIVE_BYTES,
    ),
    BundleProfile.ADMIN: BundleLimits(
        None,
        None,
        EXTENDED_BUNDLE_DECOMPRESSED_BYTES,
        EXTENDED_BUNDLE_DECOMPRESSED_BYTES,
        EXTENDED_BUNDLE_ARCHIVE_BYTES,
    ),
}

SEGMENT_RE = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
ENTRY_RELPATH_RE = re.compile(r"^lean/Conjectures(?:/[A-Z][A-Za-z0-9_]*){2,6}\.lean$")
IMPORT_LINE_RE = re.compile(r"^import ([A-Za-z0-9_.]+)$")
ANY_IMPORT_WORD_RE = re.compile(r"\bimport\b")
LEADING_ADD_RE = re.compile(r"^\s*add_\w+", re.MULTILINE)
TIGHT_PERCENT_RE = re.compile(r"[A-Za-z0-9_]%|%[A-Za-z0-9_]")
HASH_CMD_RE = re.compile(r"(?m)^\s*#[A-Za-z_]")
SET_OPTION_LINE_RE = re.compile(r"^\s*set_option\b.*$", re.MULTILINE)
ALLOWED_SET_OPTION_RE = re.compile(
    r"^\s*set_option\s+(maxRecDepth|maxHeartbeats|synthInstance\.maxSize|synthInstance\.maxHeartbeats)\s+(\d+)\s+in\s*$"
)
# Empirically calibrated across all 29,106 accepted .lean files in main (0.00% false positives).
# Note: maxHeartbeats 0 is preserved because 1,914 accepted main files rely on it; worker cgroup RAM + timeout enforce runtime bounds.
SET_OPTION_BOUNDS: dict[str, tuple[int, int]] = {
    "maxHeartbeats": (0, 1_000_000_000),
    "maxRecDepth": (1, 2_000_000),
    "synthInstance.maxHeartbeats": (1, 500_000),
    "synthInstance.maxSize": (1, 2_048),
}
MAX_HEARTBEATS_OPTION_OCCURRENCES_PER_FILE = 1_000
# Blocks unguarded `interval_cases/fin_cases ... <;> try decide` (without `+kernel`), which expands
# elaborator proof terms on false branches before `try` swallows the failure (0 / 29,106 FP on main).
TACTIC_BOMB_RE = re.compile(
    r"\b(?:interval_cases|fin_cases)\b[^\n;]*(?:\n[^\n;]*){0,3}?<;>\s*try\s*\(?\s*decide(?!\s*\+\s*kernel)\b"
)
ATTRIBUTE_TOKEN_RE = re.compile(r"@\[([^\]]*)\]")


_LEAN_COMMENT_OUTSIDE_RE = re.compile(r"--|/-")
_LEAN_COMMENT_INSIDE_RE = re.compile(r"/-|-/")


def strip_lean_comments(text: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments while preserving newlines."""
    if "--" not in text and "/-" not in text:
        return text
    out: list[str] = []
    pos = 0
    depth = 0
    n = len(text)
    while pos < n:
        if depth == 0:
            m = _LEAN_COMMENT_OUTSIDE_RE.search(text, pos)
            if not m:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            if m.group(0) == "--":
                nl = text.find("\n", m.end())
                if nl == -1:
                    break
                pos = nl
            else:
                depth = 1
                pos = m.end()
        else:
            m = _LEAN_COMMENT_INSIDE_RE.search(text, pos)
            if not m:
                out.append("\n" * text.count("\n", pos))
                break
            out.append("\n" * text.count("\n", pos, m.start()))
            if m.group(0) == "/-":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    out.append(" ")
            pos = m.end()
    return "".join(out)

FORBIDDEN_WORDS_RE = re.compile(
    r"(?<!\.)\b(?:"
    r"sorry|admit|axiom|opaque|unsafe|partial|implemented_by|extern"
    r"|native_decide|bv_decide|ofReduce|reduceNat|reduceBool"
    r"|macro|macro_rules|elab|syntax|declare_syntax_cat|notation|infix|infixl|infixr|prefix|postfix"
    r"|attribute|initialize|run_cmd|run_meta"
    r"|Lean|IO|Meta|Elab|Lake|System|FS|Process|EIO"
    r")\b"
)

ALLOWED_BASE_IMPORT_PREFIXES = (
    "Init",
    "Std",
    "Batteries",
    "Mathlib",
    "ResearchSupport",
    "Main",
    "Statements",
    "Lib",
    "New",
)

GRH_IMPORT_PREFIXES = ("Main", "Statements", "Lib", "New")


def is_grh_import(mod: str) -> bool:
    """Return True if `mod` belongs to the 803-module GRH foundation (Main/Statements/Lib.*/New.*)."""
    head = mod.split(".", 1)[0]
    return head in GRH_IMPORT_PREFIXES

STATEMENT_FORBIDDEN_RE = re.compile(
    r"(?:/\-|\-/|--|#[A-Za-z_][A-Za-z0-9_]*"
    r"|(?<!\.)\b(?:sorry|admit|axiom|opaque|unsafe|partial|implemented_by|extern"
    r"|elab|macro|macro_rules|syntax|command|initialize|set_option|open|import"
    r"|namespace|section|end|theorem|lemma|def|example|structure|inductive"
    r"|class|instance|variable|universe|attribute|noncomputable|mutual|export"
    r"|private|protected|scoped|local|deriving|run_cmd|run_meta)\b)"
)

BIDI_OR_INVISIBLE = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)


@dataclass(frozen=True)
class GuardViolation:
    file: str
    code: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"file": self.file, "code": self.code, "message": self.message}
        if self.line is not None:
            out["line"] = self.line
        return out


@dataclass
class GuardResult:
    ok: bool
    violations: list[GuardViolation]
    entry_file: str = ""
    entry_module: str = ""
    files: dict[str, bytes] | None = None
    submission_dag: dict[str, list[str]] | None = None
    external_dag: dict[str, list[str]] | None = None
    uses_grh: bool = False


def module_from_relpath(relpath: str) -> str:
    """Convert 'lean/Conjectures/Cuts/TaskX/M01.lean' -> 'Conjectures.Cuts.TaskX.M01'."""
    stripped = relpath.removeprefix("lean/").removesuffix(".lean")
    return stripped.replace("/", ".")


def relpath_from_module(module: str) -> str:
    return "lean/" + module.replace(".", "/") + ".lean"


def is_base_import(mod: str) -> bool:
    root = mod.split(".", 1)[0]
    return root in ALLOWED_BASE_IMPORT_PREFIXES


@dataclass
class StatementImportResolution:
    ok: bool
    violations: list[GuardViolation]
    external_dag: dict[str, list[str]]
    uses_grh: bool = False
    has_community_deps: bool = False


def resolve_statement_imports(
    statement_imports: list[str],
    main_community_graph: dict[str, list[str]],
) -> StatementImportResolution:
    """Validate ordered `statement_imports` and compute their transitive official Conjectures.* DAG.

    Returns user-attributable GuardViolations (syntax error, disallowed prefix, unknown community
    module, or closure limit exceeded). Callers must separately check repo snapshot availability
    (HTTP 503) before treating an unmerged community module as a permanent user error (HTTP 422).
    """
    violations: list[GuardViolation] = []
    external_roots: list[str] = []
    external_root_set: set[str] = set()
    uses_grh = False

    for raw_imp in statement_imports:
        imp = raw_imp.strip() if isinstance(raw_imp, str) else ""
        if not imp or imp != raw_imp or not MODULE_NAME_RE.match(imp):
            violations.append(
                GuardViolation(
                    "<statement_imports>",
                    "invalid_statement_import",
                    f"invalid Lean module name in statement_imports: {raw_imp!r}",
                )
            )
            continue
        if is_base_import(imp):
            if is_grh_import(imp):
                uses_grh = True
            continue
        if imp.startswith("Conjectures."):
            if imp not in main_community_graph:
                violations.append(
                    GuardViolation(
                        "<statement_imports>",
                        "unknown_external_import",
                        f"external module {imp!r} is not merged in main branch",
                    )
                )
            elif imp not in external_root_set:
                external_root_set.add(imp)
                external_roots.append(imp)
        else:
            violations.append(
                GuardViolation(
                    "<statement_imports>",
                    "disallowed_import",
                    f"import {imp!r} is not permitted in statement_imports",
                )
            )

    if violations:
        return StatementImportResolution(
            ok=False,
            violations=violations,
            external_dag={},
            uses_grh=uses_grh,
            has_community_deps=bool(external_roots),
        )

    external_dag: dict[str, list[str]] = {}
    ext_seen: set[str] = set()
    ext_stack = list(external_roots)
    while ext_stack:
        cur = ext_stack.pop()
        if cur in ext_seen:
            continue
        ext_seen.add(cur)
        all_cur_imps = main_community_graph.get(cur, [])
        if not uses_grh and any(is_grh_import(imp) for imp in all_cur_imps):
            uses_grh = True
        deps = [d for d in all_cur_imps if d.startswith("Conjectures.") and d in main_community_graph]
        external_dag[cur] = deps
        for d in deps:
            if d not in ext_seen:
                ext_stack.append(d)

    if len(external_dag) > MAX_EXTERNAL_CLOSURE:
        return StatementImportResolution(
            ok=False,
            violations=[
                GuardViolation(
                    "<statement_imports>",
                    "external_closure_exceeded",
                    f"transitive external Conjectures.* closure is {len(external_dag)} > {MAX_EXTERNAL_CLOSURE}",
                )
            ],
            external_dag={},
            uses_grh=uses_grh,
            has_community_deps=bool(external_dag),
        )

    return StatementImportResolution(
        ok=True,
        violations=[],
        external_dag=external_dag,
        uses_grh=uses_grh,
        has_community_deps=bool(external_dag),
    )


# Lean term-local scope headers used in the imported Erdős statements. Keep
# global opens, arbitrary namespaces and standalone "scoped" forbidden.
_TERM_OPEN_NAMES = frozenset(
    "ArithmeticFunction ArithmeticFunction.sigma Asymptotics BigOperators Cardinal Configuration "
    "ENNReal EuclideanGeometry Filter Finset MeasureTheory Metric Nat Ordinal Polynomial Real Set "
    "SimpleGraph Topology".split()
)
_TERM_SCOPED_NAMES = frozenset(
    "ArithmeticFunction ArithmeticFunction.omega ArithmeticFunction.sigma Asymptotics BigOperators "
    "Cardinal Classical ENNReal EuclideanGeometry Finset NNReal Nat Nat.Prime Omega Ordinal Pointwise "
    "Polynomial Real Topology omega".split()
)


def _is_local_open_header(line: str) -> bool:
    # A whole ASCII header on its own line, without comments, aliases or options.
    if not (line.startswith("open ") and line.endswith(" in")):
        return False
    names = line[5:-3].split(" ")
    scoped = names[0] == "scoped"
    if scoped:
        names = names[1:]
    allowed = _TERM_SCOPED_NAMES if scoped else _TERM_OPEN_NAMES
    return 1 <= len(names) <= 4 and all(name in allowed for name in names)


def _forbidden_statement_token(statement: str) -> str | None:
    # Only recognize a header at a possible term start, with a following
    # body. Scan that body normally. Never rewrite the input to hashing or Leck.
    lines = statement.rstrip(" \t\r\n").split("\n")
    term_start = True
    for index, raw_line in enumerate(lines):
        line = raw_line.strip(" \t\r")
        if not line:
            continue
        if term_start and index + 1 < len(lines) and _is_local_open_header(line):
            continue
        if match := STATEMENT_FORBIDDEN_RE.search(raw_line):
            return match.group(0)
        term_start = line == "(" or line.endswith((";", ":="))
    return None


def validate_statement_text(statement: str) -> list[GuardViolation]:
    violations: list[GuardViolation] = []
    if not statement or not statement.strip():
        violations.append(GuardViolation("<statement>", "empty_statement", "frozen_statement is empty"))
        return violations
    if len(statement.encode("utf-8")) > 8192:
        violations.append(GuardViolation("<statement>", "statement_too_large", "frozen_statement exceeds 8192 bytes"))
    if any(ch in BIDI_OR_INVISIBLE for ch in statement):
        violations.append(GuardViolation("<statement>", "invisible_char", "bidi or invisible character detected"))
    token = _forbidden_statement_token(statement)
    if token:
        violations.append(
            GuardViolation("<statement>", "forbidden_statement_token", f"forbidden token in statement: {token!r}")
        )
    return violations


def extract_and_validate_tar_gz(
    raw_archive: bytes,
    *,
    bundle_profile: BundleProfile = BundleProfile.STANDARD,
) -> tuple[dict[str, bytes], list[GuardViolation]]:
    """Safely unpack a pure-.lean .tar.gz in memory with strict anti-bomb and path checks."""
    violations: list[GuardViolation] = []
    limits = BUNDLE_LIMITS[bundle_profile]
    if len(raw_archive) > limits.max_archive_bytes:
        return {}, [
            GuardViolation("<archive>", "archive_too_large", f"archive exceeds {limits.max_archive_bytes} bytes")
        ]

    files: dict[str, bytes] = {}
    total_bytes = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_archive), mode="rb") as gz:
            tar_bytes = gz.read(limits.max_decompressed_bytes + 1)
        if len(tar_bytes) > limits.max_decompressed_bytes:
            return {}, [
                GuardViolation(
                    "<archive>",
                    "decompressed_payload_too_large",
                    f"decompressed tar exceeds {limits.max_decompressed_bytes} bytes",
                )
            ]
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf:
                raw_name = member.name.replace("\\", "/")
                if raw_name.startswith("./"):
                    raw_name = raw_name[2:]
                raw_name = raw_name.rstrip("/")
                if member.size < 0:
                    return {}, [GuardViolation(raw_name, "invalid_entry_size", "negative tar member size")]
                if not raw_name or raw_name == ".":
                    continue
                if member.isdir():
                    continue
                if not member.isfile() or member.issparse():
                    violations.append(
                        GuardViolation(raw_name, "disallowed_entry_type", "only regular .lean files are allowed")
                    )
                    continue
                p = PurePosixPath(raw_name)
                if raw_name.startswith("/") or any(part in ("", ".", "..") for part in p.parts):
                    violations.append(GuardViolation(raw_name, "unsafe_path", "absolute or traversal path rejected"))
                    continue
                if any(part.startswith(".") for part in p.parts):
                    violations.append(
                        GuardViolation(raw_name, "hidden_file", "hidden files or directories are forbidden")
                    )
                    continue
                if not raw_name.endswith(".lean"):
                    violations.append(GuardViolation(raw_name, "non_lean_file", "only .lean files may be included"))
                    continue
                if limits.max_file_bytes is not None and member.size > limits.max_file_bytes:
                    violations.append(
                        GuardViolation(
                            raw_name,
                            "file_too_large",
                            f"file size {member.size} exceeds {limits.max_file_bytes} bytes (128 KiB)",
                        )
                    )
                    continue
                total_bytes += member.size
                if total_bytes > limits.max_source_bytes:
                    violations.append(
                        GuardViolation(
                            raw_name,
                            "bundle_too_large",
                            f"uncompressed source exceeds {limits.max_source_bytes} bytes",
                        )
                    )
                    break
                if raw_name in files:
                    violations.append(GuardViolation(raw_name, "duplicate_entry", "duplicate file path in archive"))
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    violations.append(GuardViolation(raw_name, "unreadable_entry", "failed to read archive entry"))
                    continue
                files[raw_name] = fobj.read()
                if limits.max_files is not None and len(files) > limits.max_files:
                    violations.append(
                        GuardViolation("<archive>", "too_many_files", f"file count exceeds {limits.max_files}")
                    )
                    break
    except (tarfile.TarError, OSError, EOFError, RecursionError, zlib.error) as exc:
        return {}, [GuardViolation("<archive>", "invalid_targz", f"failed to read .tar.gz: {exc}")]

    if not files and not violations:
        violations.append(GuardViolation("<archive>", "empty_archive", "archive contains no .lean files"))
    return files, violations


def scan_lean_file(relpath: str, blob: bytes) -> tuple[list[str], list[GuardViolation]]:
    """Scan one .lean file for encoding, formatting, forbidden tokens, and top-level imports."""
    violations: list[GuardViolation] = []
    if b"\x00" in blob:
        return [], [GuardViolation(relpath, "nul_byte", "NUL byte found in source")]
    if blob.startswith(b"\xef\xbb\xbf"):
        violations.append(GuardViolation(relpath, "utf8_bom", "UTF-8 BOM is forbidden"))
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [], [GuardViolation(relpath, "invalid_utf8", f"not valid UTF-8: {exc}")]

    if "\r" in text:
        violations.append(GuardViolation(relpath, "crlf_line_ending", "CRLF (\\r) is forbidden; use LF only"))
    if any(ch in BIDI_OR_INVISIBLE for ch in text):
        violations.append(GuardViolation(relpath, "invisible_char", "bidi or invisible character detected"))
    if '"' in text:
        violations.append(GuardViolation(relpath, "double_quote", "double quote '\"' is forbidden"))
    if "«" in text or "»" in text:
        violations.append(GuardViolation(relpath, "guillemet", "guillemet quotes «» are forbidden"))

    # Parse imports strictly from top of file (allowing leading blank lines only).
    lines = text.split("\n")
    imports: list[str] = []
    seen_imports: set[str] = set()
    body_start_idx = 0
    for idx, line in enumerate(lines):
        if line == "":
            continue
        m = IMPORT_LINE_RE.match(line)
        if m:
            mod = m.group(1)
            if mod not in seen_imports:
                seen_imports.add(mod)
                imports.append(mod)
            body_start_idx = idx + 1
            continue
        body_start_idx = idx
        break

    body_text = "\n".join(lines[body_start_idx:])
    m_imp = ANY_IMPORT_WORD_RE.search(body_text)
    if m_imp:
        line_no = body_start_idx + body_text[: m_imp.start()].count("\n") + 1
        violations.append(
            GuardViolation(relpath, "body_import", "'import' word is forbidden outside top import header", line=line_no)
        )

    m_forb = FORBIDDEN_WORDS_RE.search(body_text)
    if m_forb:
        line_no = body_start_idx + body_text[: m_forb.start()].count("\n") + 1
        violations.append(
            GuardViolation(
                relpath, "forbidden_token", f"forbidden identifier/keyword: {m_forb.group(0)!r}", line=line_no
            )
        )

    m_pct = TIGHT_PERCENT_RE.search(body_text)
    if m_pct:
        line_no = body_start_idx + body_text[: m_pct.start()].count("\n") + 1
        violations.append(
            GuardViolation(relpath, "tight_percent", "operator '%' must be surrounded by spaces", line=line_no)
        )

    m_hash = HASH_CMD_RE.search(body_text)
    if m_hash:
        line_no = body_start_idx + body_text[: m_hash.start()].count("\n") + 1
        violations.append(GuardViolation(relpath, "hash_command", "# commands are forbidden", line=line_no))

    m_add = LEADING_ADD_RE.search(body_text)
    if m_add:
        line_no = body_start_idx + body_text[: m_add.start()].count("\n") + 1
        violations.append(
            GuardViolation(relpath, "leading_add_ident", "line-leading 'add_*' identifier is forbidden", line=line_no)
        )

    max_hb_count = 0
    for m_opt in SET_OPTION_LINE_RE.finditer(body_text):
        line_str = m_opt.group(0)
        line_no = body_start_idx + body_text[: m_opt.start()].count("\n") + 1
        m_allowed = ALLOWED_SET_OPTION_RE.match(line_str)
        if not m_allowed:
            violations.append(
                GuardViolation(
                    relpath, "disallowed_set_option", f"disallowed set_option: {line_str.strip()!r}", line=line_no
                )
            )
            continue
        opt_name = m_allowed.group(1)
        opt_val = int(m_allowed.group(2))
        lo, hi = SET_OPTION_BOUNDS[opt_name]
        if opt_val < lo or opt_val > hi:
            violations.append(
                GuardViolation(
                    relpath,
                    "set_option_out_of_range",
                    f"set_option {opt_name} {opt_val} in is out of allowed range [{lo}, {hi}]",
                    line=line_no,
                )
            )
        if opt_name == "maxHeartbeats":
            max_hb_count += 1

    if len(blob) <= MAX_SINGLE_FILE_BYTES and max_hb_count > MAX_HEARTBEATS_OPTION_OCCURRENCES_PER_FILE:
        violations.append(
            GuardViolation(
                relpath,
                "too_many_max_heartbeats_options",
                f"file contains {max_hb_count} set_option maxHeartbeats lines (max {MAX_HEARTBEATS_OPTION_OCCURRENCES_PER_FILE})",
            )
        )

    if ("interval_cases" in body_text or "fin_cases" in body_text) and "decide" in body_text:
        stripped_body = strip_lean_comments(body_text)
        m_bomb = TACTIC_BOMB_RE.search(stripped_body)
        if m_bomb:
            line_no = body_start_idx + stripped_body[: m_bomb.start()].count("\n") + 1
            violations.append(
                GuardViolation(
                    relpath,
                    "tactic_bomb",
                    "disallowed proof-bomb pattern 'interval_cases/fin_cases <;> try decide' (without +kernel): "
                    "filter invalid cases first (e.g. omega/norm_num) or use 'decide +kernel'",
                    line=line_no,
                )
            )

    for m_attr in ATTRIBUTE_TOKEN_RE.finditer(body_text):
        inner = m_attr.group(1).strip()
        if inner not in ("simp", "local simp"):
            line_no = body_start_idx + body_text[: m_attr.start()].count("\n") + 1
            violations.append(
                GuardViolation(
                    relpath,
                    "disallowed_attribute",
                    f"only @[simp] / @[local simp] allowed, got @[{inner}]",
                    line=line_no,
                )
            )

    return imports, violations


def parse_imports_fast(text: str) -> list[str]:
    """Extract top-level import module names from an already-trusted main-branch .lean file."""
    imports: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        m = IMPORT_LINE_RE.match(s)
        if m:
            imports.append(m.group(1))
        elif s.startswith("import "):
            parts = s.split()
            if len(parts) >= 2:
                imports.append(parts[1])
        else:
            break
    return imports


def validate_bundle(
    raw_archive: bytes,
    *,
    expected_module: str,
    expected_entry_file: str | None,
    main_community_graph: dict[str, list[str]],
    bundle_profile: BundleProfile = BundleProfile.STANDARD,
) -> GuardResult:
    """Run complete Master-side Policy v4 validation and compute submission_dag + external_dag."""
    files, violations = extract_and_validate_tar_gz(raw_archive, bundle_profile=bundle_profile)
    if violations:
        return GuardResult(ok=False, violations=violations)

    entry_file = expected_entry_file or relpath_from_module(expected_module)
    if not ENTRY_RELPATH_RE.match(entry_file):
        return GuardResult(
            ok=False,
            violations=[
                GuardViolation(
                    entry_file,
                    "invalid_entry_path",
                    "entry file must match lean/Conjectures/<Seg1>/<Seg2>[/...].lean (2-6 segments, [A-Z][A-Za-z0-9_]*)",
                )
            ],
        )
    if module_from_relpath(entry_file) != expected_module:
        return GuardResult(
            ok=False,
            violations=[
                GuardViolation(
                    entry_file, "module_path_mismatch", f"entry_file does not match module {expected_module}"
                )
            ],
        )
    if entry_file not in files:
        return GuardResult(
            ok=False,
            violations=[GuardViolation(entry_file, "missing_entry_file", f"archive missing entry file {entry_file}")],
        )

    helper_prefix = entry_file.removesuffix(".lean") + "/"
    module_to_path: dict[str, str] = {}
    for relpath in sorted(files):
        if relpath != entry_file:
            if not relpath.startswith(helper_prefix):
                violations.append(
                    GuardViolation(relpath, "outside_helper_root", f"auxiliary file must reside under {helper_prefix}")
                )
                continue
            tail = relpath[len(helper_prefix) :].removesuffix(".lean")
            parts = tail.split("/")
            # Depth counts subdir levels (excluding filename itself)
            if len(parts) - 1 > MAX_SUBDIR_DEPTH:
                violations.append(
                    GuardViolation(
                        relpath, "subdir_too_deep", f"subdirectory nesting exceeds {MAX_SUBDIR_DEPTH} levels"
                    )
                )
            if any(not SEGMENT_RE.match(seg) for seg in parts):
                violations.append(
                    GuardViolation(
                        relpath, "invalid_naming", "every directory/file segment must match [A-Z][A-Za-z0-9_]*"
                    )
                )
        mod = module_from_relpath(relpath)
        module_to_path[mod] = relpath

    if violations:
        return GuardResult(ok=False, violations=violations)

    # Scan each .lean file
    raw_imports: dict[str, list[str]] = {}
    for mod, relpath in sorted(module_to_path.items()):
        imps, file_viols = scan_lean_file(relpath, files[relpath])
        violations.extend(file_viols)
        raw_imports[mod] = imps

    if violations:
        return GuardResult(ok=False, violations=violations)

    # Build submission DAG & validate reachability / acyclicity / external closure
    submission_mods = set(module_to_path.keys())
    submission_dag: dict[str, list[str]] = {}
    external_roots: list[str] = []
    external_root_set: set[str] = set()

    for mod, imps in raw_imports.items():
        local_deps: list[str] = []
        for imp in imps:
            if imp in submission_mods:
                local_deps.append(imp)
            elif is_base_import(imp):
                continue
            elif imp.startswith("Conjectures."):
                if imp not in main_community_graph:
                    violations.append(
                        GuardViolation(
                            module_to_path[mod],
                            "unknown_external_import",
                            f"external module {imp!r} is not merged in main branch",
                        )
                    )
                else:
                    if imp not in external_root_set:
                        external_root_set.add(imp)
                        external_roots.append(imp)
            else:
                violations.append(
                    GuardViolation(module_to_path[mod], "disallowed_import", f"import {imp!r} is not permitted")
                )
        submission_dag[mod] = local_deps

    if violations:
        return GuardResult(ok=False, violations=violations)

    # Restrict the cycle check to the graph reachable from the entry module.
    reachable: dict[str, list[str]] = {}
    pending = [expected_module]
    while pending:
        node = pending.pop()
        if node not in reachable:
            reachable[node] = submission_dag[node]
            pending.extend(reachable[node])
    try:
        TopologicalSorter(reachable).prepare()
    except CycleError as exc:
        cycle = exc.args[1]
        violation = GuardViolation(
            module_to_path[cycle[0]], "import_cycle", f"cyclic import detected: {' -> '.join(cycle)}"
        )
        return GuardResult(ok=False, violations=[violation])

    unreachable = sorted(submission_mods - reachable.keys())
    if unreachable:
        for mod in unreachable:
            violations.append(
                GuardViolation(
                    module_to_path[mod],
                    "unreachable_module",
                    f"module {mod} is not reachable from entry {expected_module}",
                )
            )
        return GuardResult(ok=False, violations=violations)

    # Compute transitive external community DAG (must be <= MAX_EXTERNAL_CLOSURE)
    external_dag: dict[str, list[str]] = {}
    ext_seen: set[str] = set()
    ext_stack = list(external_roots)
    uses_grh = any(is_grh_import(imp) for imps in raw_imports.values() for imp in imps)
    while ext_stack:
        cur = ext_stack.pop()
        if cur in ext_seen:
            continue
        ext_seen.add(cur)
        all_cur_imps = main_community_graph.get(cur, [])
        if not uses_grh and any(is_grh_import(imp) for imp in all_cur_imps):
            uses_grh = True
        deps = [d for d in all_cur_imps if d.startswith("Conjectures.") and d in main_community_graph]
        external_dag[cur] = deps
        for d in deps:
            if d not in ext_seen:
                ext_stack.append(d)

    if len(external_dag) > MAX_EXTERNAL_CLOSURE:
        return GuardResult(
            ok=False,
            violations=[
                GuardViolation(
                    entry_file,
                    "external_closure_exceeded",
                    f"transitive external Conjectures.* closure is {len(external_dag)} > {MAX_EXTERNAL_CLOSURE}",
                )
            ],
        )

    return GuardResult(
        ok=True,
        violations=[],
        entry_file=entry_file,
        entry_module=expected_module,
        files=files,
        submission_dag=submission_dag,
        external_dag=external_dag,
        uses_grh=uses_grh,
    )
