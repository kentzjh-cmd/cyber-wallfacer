"""Zero-dependency Java Spring Boot / Spring MVC route, auth, and CALLS extractor.

Supports:
- Class-level ``@RestController`` / ``@Controller`` + ``@RequestMapping``
- Method-level ``@GetMapping`` / ``@PostMapping`` / ``@PutMapping`` /
  ``@DeleteMapping`` / ``@PatchMapping`` / ``@RequestMapping``
- Parameter carriers: ``@PathVariable``, ``@RequestParam``, ``@RequestBody``,
  ``@RequestHeader``
- Auth guards: ``@PreAuthorize``, ``@Secured``, ``@RolesAllowed``, plus
  ``SecurityFilterChain`` / ``HttpSecurity`` ``.requestMatchers(...).authenticated()``
  / ``.hasRole(...)`` / ``.permitAll()`` rules
- Bounded multi-hop ``Controller -> Service -> Repository/Helper`` (including
  ``*Impl`` and ``I<Name> -> <Name>Impl`` implementations plus static helper
  calls) and same-class helper ``CALLS`` binding to ``CODE_SINK`` nodes

All parsing uses pure Python stdlib (zero third-party AST dependencies).
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass

from wallfacer.collectors.code_extractors import (
    ExtractedRoute,
    emit_auth_guard_nodes_and_edges,
    find_brace_block_end,
    join_route_paths,
)
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import files_match

_CLASS_DECL_RE = re.compile(
    r"^\s*(?:public|protected|private)?\s*(?:abstract\s+|final\s+)?"
    r"(?:class|interface|record)\s+(?P<name>[A-Za-z_]\w*)\b"
)

# Method declaration inside a class body (visibility modifier or annotated method)
_METHOD_DECL_RE = re.compile(
    r"^\s*(?:public|protected|private)\s+"
    r"(?:(?:static|final|synchronized|abstract|default)\s+)*"
    r"(?:<[^>]+>\s+)?"
    r"(?P<ret>[A-Za-z_][\w$.<>, ?\[\]]*?)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*\(",
)

# Field injection / constructor field declarations:
#   private final OrderService orderService;
#   @Autowired private OrderRepository orderRepo;
_FIELD_DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:private|protected|public)?\s*(?:final\s+)?"
    r"(?P<type>[A-Za-z_]\w*)(?:<[^>]+>)?\s+(?P<var>[A-Za-z_]\w*)\s*(?:=|;)"
)

_MAPPING_ANN_RE = re.compile(
    r"@(?P<ann>GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)"
    r"(?:\s*\((?P<args>[^)]*)\))?",
)

_AUTH_ANN_RE = re.compile(
    r"@(?P<ann>PreAuthorize|Secured|RolesAllowed)\s*\((?P<args>[^)]*)\)",
)

_QUOTED_STR_RE = re.compile(r"\"([^\"]*)\"")
_REQUEST_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)")
_BRACE_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_]\w*)(?::[^}]+)?\}")

# Spring parameter annotations in method signature
_PARAM_ANN_RE = re.compile(
    r"@(?P<ann>PathVariable|RequestParam|RequestHeader|RequestBody)"
    r"(?:\s*\((?P<args>[^)]*)\))?"
    r"\s+(?:final\s+)?(?:@\w+(?:\([^)]*\))?\s+)*"
    r"[A-Za-z_][\w$.<>, ?\[\]]*\s+(?P<var>[A-Za-z_]\w*)",
)
_NAMED_ATTR_RE = re.compile(r"(?:value|name)\s*=\s*\"([^\"]+)\"")

# SecurityFilterChain / HttpSecurity matcher rules
_SEC_MATCHER_RE = re.compile(
    r"\.(?:(?P<kind>requestMatchers|antMatchers|mvcMatchers)\s*\((?P<patterns>[^)]*)\)|(?P<any_kind>anyRequest)\s*\(\s*\))"
    r"\s*\.\s*(?P<action>permitAll|authenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(",
)
_HTTP_METHOD_RE = re.compile(r"\bHttpMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")

_MEMBER_CALL_RE = re.compile(r"(?P<obj>[A-Za-z_]\w*)\s*\.\s*(?P<method>[A-Za-z_]\w*)\s*\(")
_DIRECT_CALL_RE = re.compile(r"(?<![.\w])(?P<method>[A-Za-z_]\w*)\s*\(")

_JAVA_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "new",
        "throw",
        "super",
        "this",
        "synchronized",
        "assert",
    }
)

_IGNORED_FIELD_TYPES = _JAVA_KEYWORDS | frozenset(
    {
        "String",
        "int",
        "long",
        "boolean",
        "double",
        "float",
        "byte",
        "short",
        "char",
        "Logger",
        "Object",
        "void",
        "package",
        "import",
        "class",
        "interface",
        "record",
        "enum",
        "extends",
        "implements",
        "case",
        "default",
        "else",
        "try",
        "finally",
        "do",
        "break",
        "continue",
        "instanceof",
        "static",
        "final",
        "abstract",
        "volatile",
        "transient",
    }
)

_QUOTED_OR_CHAR_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _strip_comments_and_strings(line: str) -> str:
    """Strip string/char literals and trailing ``//`` comments for brace-depth tracking."""
    no_strings = _QUOTED_OR_CHAR_RE.sub("", line)
    comment_idx = no_strings.find("//")
    if comment_idx >= 0:
        no_strings = no_strings[:comment_idx]
    return no_strings


def _scan_class_level_fields(
    lines: list[str],
    class_start_idx: int,
    class_end_line: int,
) -> dict[str, str]:
    """Scan only direct class-body (brace depth 1) field declarations."""
    field_types: dict[str, str] = {}
    body_end_idx = min(class_end_line, len(lines))
    depth = 0
    seen_open = False
    for j in range(class_start_idx, body_end_idx):
        line = lines[j]
        stripped = line.lstrip()
        is_comment = (
            not stripped
            or stripped.startswith("//")
            or stripped.startswith("/*")
            or stripped.startswith("*")
        )
        if seen_open and depth == 1 and j > class_start_idx and not is_comment:
            fmatch = _FIELD_DECL_RE.match(line)
            if fmatch:
                ftype = fmatch.group("type")
                fvar = fmatch.group("var")
                if ftype not in _IGNORED_FIELD_TYPES and fvar not in _JAVA_KEYWORDS:
                    field_types[fvar] = ftype
        cleaned = _strip_comments_and_strings(line)
        opens = cleaned.count("{")
        closes = cleaned.count("}")
        if opens > 0:
            seen_open = True
        depth += opens - closes
        if seen_open and depth <= 0:
            break
    return field_types

_MAPPING_TO_METHOD: dict[str, str] = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}


@dataclass(frozen=True, slots=True)
class JavaMethod:
    """A Java class method with its source line range."""

    class_name: str
    name: str
    file: str
    start_line: int
    end_line: int

    @property
    def qualified_name(self) -> str:
        return f"{self.class_name}.{self.name}"


@dataclass(frozen=True, slots=True)
class SecurityMatcherRule:
    """A Spring Security ``requestMatchers(...).authenticated()/permitAll()`` rule."""

    pattern: str
    auth_required: bool
    action: str
    file: str
    line: int
    http_method: str | None = None


@dataclass(frozen=True, slots=True)
class _JavaRouteRecord:
    route: ExtractedRoute
    class_name: str
    method_name: str
    start_line: int
    end_line: int
    field_types: dict[str, str]
    auth_evidence_location: str = ""
    permission_annotations: tuple[str, ...] = ()


def _parse_mapping_paths(args: str | None) -> list[str]:
    """Extract route path strings from a Spring mapping annotation argument string."""
    if not args or not args.strip():
        return [""]
    cleaned = args.strip()
    # Look for value=... or path=...
    named = re.search(
        r"(?:value|path)\s*=\s*(?P<rhs>\"[^\"]*\"|\{[^}]*\})",
        cleaned,
    )
    if named:
        found = _QUOTED_STR_RE.findall(named.group("rhs"))
        return found if found else [""]
    # Positional string literal or array before any other named attribute
    if not re.match(r"^[A-Za-z_]\w*\s*=", cleaned):
        if cleaned.startswith("{"):
            first_chunk = cleaned.split("}", 1)[0]
            found = _QUOTED_STR_RE.findall(first_chunk)
            if found:
                return found
        elif cleaned.startswith('"'):
            first_match = _QUOTED_STR_RE.match(cleaned)
            if first_match:
                return [first_match.group(1)]
    return [""]


def _parse_mapping_methods(ann_name: str, args: str | None) -> list[str]:
    if ann_name in _MAPPING_TO_METHOD:
        return [_MAPPING_TO_METHOD[ann_name]]
    if args:
        methods = [m.upper() for m in _REQUEST_METHOD_RE.findall(args)]
        if methods:
            return methods
    return ["ANY"]


_AUTH_ANN_HEAD_RE = re.compile(r"@(?P<ann>PreAuthorize|Secured|RolesAllowed)\s*\(")


def _iter_auth_annotations(ann_block: str) -> list[tuple[str, str]]:
    """Return ``(annotation_name, args_text)`` pairs with balanced-parenthesis parsing.

    SpEL expressions inside ``@PreAuthorize("...")`` commonly contain nested
    parentheses such as ``@ss.hasPermi('system:notice:query')`` or
    ``hasRole('ADMIN')``, so a naive ``[^)]*`` regex truncates the expression.
    """
    results: list[tuple[str, str]] = []
    for match in _AUTH_ANN_HEAD_RE.finditer(ann_block):
        ann = match.group("ann")
        start = match.end()
        depth = 1
        in_quote: str | None = None
        escaped = False
        end = start
        while end < len(ann_block) and depth > 0:
            ch = ann_block[end]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif in_quote is not None:
                if ch == in_quote:
                    in_quote = None
            elif ch in ('"', "'"):
                in_quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        args = ann_block[start:end].strip()
        results.append((ann, args))
    return results


def _extract_auth_from_annotations(ann_block: str) -> list[str]:
    guards: list[str] = []
    for ann, args in _iter_auth_annotations(ann_block):
        if ann == "PreAuthorize" and "permitAll" in args:
            continue
        label = f"@{ann}"
        if label not in guards:
            guards.append(label)
    return guards


def _extract_permission_annotations(ann_block: str) -> list[str]:
    """Return full permission annotation expressions (e.g. ``@PreAuthorize("@ss.hasPermi('...')")``)."""
    annotations: list[str] = []
    for ann, args in _iter_auth_annotations(ann_block):
        if ann == "PreAuthorize" and "permitAll" in args:
            continue
        expr = f"@{ann}({args})" if args else f"@{ann}"
        if expr not in annotations:
            annotations.append(expr)
    return annotations


def _extract_signature_text(lines: list[str], start_idx: int) -> str:
    """Collect a Java method signature from ``start_idx`` through its closing ``)``."""
    collected: list[str] = []
    depth = 0
    seen_open = False
    for idx in range(start_idx, min(start_idx + 12, len(lines))):
        line = lines[idx]
        collected.append(line)
        for ch in line:
            if ch == "(":
                depth += 1
                seen_open = True
            elif ch == ")" and seen_open:
                depth -= 1
                if depth <= 0:
                    return "\n".join(collected)
    return "\n".join(collected)


def _extract_java_params(signature: str, route_path: str) -> dict[str, tuple[str, ...]]:
    path_params: list[str] = []
    query_params: list[str] = []
    header_params: list[str] = []
    body_params: list[str] = []

    for match in _BRACE_PATH_PARAM_RE.finditer(route_path):
        name = match.group(1)
        if name not in path_params:
            path_params.append(name)

    for match in _PARAM_ANN_RE.finditer(signature):
        ann = match.group("ann")
        args = (match.group("args") or "").strip()
        var = match.group("var")

        param_name = var
        if args:
            named = _NAMED_ATTR_RE.search(args)
            if named:
                param_name = named.group(1)
            else:
                quoted = _QUOTED_STR_RE.search(args)
                if quoted:
                    param_name = quoted.group(1)

        if ann == "PathVariable" and param_name not in path_params:
            path_params.append(param_name)
        elif ann == "RequestParam" and param_name not in query_params:
            query_params.append(param_name)
        elif ann == "RequestHeader" and param_name not in header_params:
            header_params.append(param_name)
        elif ann == "RequestBody" and param_name not in body_params:
            body_params.append(param_name)

    return {
        "path_params": tuple(path_params),
        "query_params": tuple(query_params),
        "header_params": tuple(header_params),
        "body_params": tuple(body_params),
    }


def _collect_preceding_annotations(lines: list[str], decl_idx: int) -> str:
    """Gather contiguous ``@Annotation(...)`` lines immediately above ``decl_idx``."""
    collected: list[str] = []
    idx = decl_idx - 1
    while idx >= 0:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
            idx -= 1
            continue
        if stripped.startswith("@") or (collected and not stripped.endswith(";") and not stripped.endswith("}")):
            collected.append(stripped)
            idx -= 1
            continue
        break
    collected.reverse()
    return "\n".join(collected)


def extract_security_matcher_rules(text: str, file_path: str) -> list[SecurityMatcherRule]:
    """Extract Spring Security ``SecurityFilterChain`` / ``HttpSecurity`` matcher rules."""
    if (
        "requestMatchers" not in text
        and "antMatchers" not in text
        and "mvcMatchers" not in text
        and "anyRequest" not in text
    ):
        return []
    rules: list[SecurityMatcherRule] = []
    for match in _SEC_MATCHER_RE.finditer(text):
        action = match.group("action")
        line_no = text.count("\n", 0, match.start()) + 1
        auth_required = action != "permitAll"
        if match.group("any_kind"):
            rules.append(
                SecurityMatcherRule(
                    pattern="/**",
                    auth_required=auth_required,
                    action=action,
                    file=file_path,
                    line=line_no,
                    http_method=None,
                )
            )
            continue
        patterns_raw = match.group("patterns") or ""
        method_match = _HTTP_METHOD_RE.search(patterns_raw)
        http_method = method_match.group(1) if method_match else None
        for pattern in _QUOTED_STR_RE.findall(patterns_raw):
            rules.append(
                SecurityMatcherRule(
                    pattern=pattern,
                    auth_required=auth_required,
                    action=action,
                    file=file_path,
                    line=line_no,
                    http_method=http_method,
                )
            )
    return rules


@functools.lru_cache(maxsize=512)
def _ant_segment_regex(segment: str) -> re.Pattern[str]:
    """Compile one Ant path segment into a regex honouring ``*`` and ``?``."""
    parts: list[str] = []
    for char in segment:
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
    return re.compile("".join(parts))


def _ant_split_path(value: str) -> tuple[str, ...]:
    """Split an Ant path into non-empty segments (empty tokens are ignored)."""
    return tuple(segment for segment in value.split("/") if segment)


@functools.lru_cache(maxsize=4096)
def _ant_match_segments(pattern_segments: tuple[str, ...], path_segments: tuple[str, ...]) -> bool:
    """Match Ant pattern segments against path segments (``**`` spans segments)."""
    if not pattern_segments:
        return not path_segments
    head = pattern_segments[0]
    if head == "**":
        # Collapse consecutive ``**`` segments to prevent redundant branching.
        rest_pattern = pattern_segments[1:]
        while rest_pattern and rest_pattern[0] == "**":
            rest_pattern = rest_pattern[1:]
        # ``**`` matches zero or more whole path segments.
        for consumed in range(len(path_segments) + 1):
            if _ant_match_segments(rest_pattern, path_segments[consumed:]):
                return True
        return False
    if not path_segments:
        return False
    if _ant_segment_regex(head).fullmatch(path_segments[0]) is None:
        return False
    return _ant_match_segments(pattern_segments[1:], path_segments[1:])


def _ant_pattern_matches(pattern: str, route_path: str) -> bool:
    """Match a Spring Ant-style route pattern against ``route_path``.

    Supported Spring ``AntPathMatcher`` semantics:
    - literal text matches exactly;
    - ``*`` matches zero or more characters **within** a single path segment;
    - ``?`` matches exactly one character within a path segment;
    - ``**`` as a whole segment matches zero or more whole path segments, so a
      trailing ``/**`` also matches the prefix itself (``/api/**`` matches
      ``/api``, ``/api/``, ``/api/users`` and ``/api/users/1``).

    ``{name}`` URI-template placeholders are matched literally.
    """
    return _ant_match_segments(_ant_split_path(pattern), _ant_split_path(route_path))


def extract_java_class_fields(text: str) -> dict[str, dict[str, str]]:
    """Extract injected/declared non-primitive field types per Java class."""
    lines = text.splitlines()
    fields_by_class: dict[str, dict[str, str]] = {}

    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue

        cls_match = _CLASS_DECL_RE.match(line)
        if cls_match:
            cls_name = cls_match.group("name")
            cls_end = find_brace_block_end(lines, idx, wait_for_params=False)
            fields_by_class[cls_name] = _scan_class_level_fields(lines, idx, cls_end)

    return fields_by_class


def extract_java_methods(text: str, file_path: str) -> list[JavaMethod]:
    """Extract all Java class methods and their body line ranges from a source file."""
    lines = text.splitlines()
    methods: list[JavaMethod] = []
    class_stack: list[tuple[str, int]] = []  # (class_name, class_end_line)

    for idx, line in enumerate(lines):
        line_no = idx + 1
        while class_stack and line_no > class_stack[-1][1]:
            class_stack.pop()

        stripped = line.lstrip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue

        cls_match = _CLASS_DECL_RE.match(line)
        if cls_match:
            cls_name = cls_match.group("name")
            cls_end = find_brace_block_end(lines, idx, wait_for_params=False)
            class_stack.append((cls_name, cls_end))
            continue

        if not class_stack:
            continue

        method_match = _METHOD_DECL_RE.match(line)
        if method_match:
            method_name = method_match.group("name")
            cur_class = class_stack[-1][0]
            # Skip constructors (return type empty or method_name == class_name)
            if method_name == cur_class or method_name in _JAVA_KEYWORDS:
                continue
            end_line = find_brace_block_end(lines, idx, wait_for_params=True)
            methods.append(
                JavaMethod(
                    class_name=cur_class,
                    name=method_name,
                    file=file_path,
                    start_line=line_no,
                    end_line=end_line,
                )
            )
    return methods


def _extract_spring_route_records(
    text: str,
    file_path: str,
    security_rules: list[SecurityMatcherRule],
) -> list[_JavaRouteRecord]:
    """Extract Spring MVC controller routes, parameters, auth guards, and injected field types."""
    if "@RestController" not in text and "@Controller" not in text and "Mapping" not in text:
        return []

    lines = text.splitlines()
    records: list[_JavaRouteRecord] = []

    idx = 0
    total_lines = len(lines)
    while idx < total_lines:
        cls_match = _CLASS_DECL_RE.match(lines[idx])
        if not cls_match:
            idx += 1
            continue

        cls_name = cls_match.group("name")
        cls_end = find_brace_block_end(lines, idx, wait_for_params=False)
        cls_anns = _collect_preceding_annotations(lines, idx)
        is_controller = "@RestController" in cls_anns or "@Controller" in cls_anns
        if not is_controller:
            idx += 1
            continue

        # Class-level @RequestMapping prefix(es)
        class_prefixes = [""]
        for m in _MAPPING_ANN_RE.finditer(cls_anns):
            if m.group("ann") == "RequestMapping":
                class_prefixes = _parse_mapping_paths(m.group("args"))
                break
        class_auth = _extract_auth_from_annotations(cls_anns)
        class_perm_anns = _extract_permission_annotations(cls_anns)

        # Scan class body (brace depth 1) for injected fields -> field_types
        body_end_idx = min(cls_end, total_lines)
        field_types = _scan_class_level_fields(lines, idx, body_end_idx)

        # Scan class body for mapped controller methods
        for j in range(idx + 1, body_end_idx):
            mmatch = _METHOD_DECL_RE.match(lines[j])
            if not mmatch:
                continue
            method_name = mmatch.group("name")
            if method_name == cls_name or method_name in _JAVA_KEYWORDS:
                continue

            method_anns = _collect_preceding_annotations(lines, j)
            mapping_matches = list(_MAPPING_ANN_RE.finditer(method_anns))
            if not mapping_matches:
                continue

            method_end = find_brace_block_end(lines, j, wait_for_params=True)
            sig = _extract_signature_text(lines, j)
            method_auth = _extract_auth_from_annotations(method_anns)
            combined_auth = list(class_auth)
            for item in method_auth:
                if item not in combined_auth:
                    combined_auth.append(item)
            combined_perm_anns = list(class_perm_anns)
            for item in _extract_permission_annotations(method_anns):
                if item not in combined_perm_anns:
                    combined_perm_anns.append(item)

            for m_ann in mapping_matches:
                ann_name = m_ann.group("ann")
                ann_args = m_ann.group("args")
                http_methods = _parse_mapping_methods(ann_name, ann_args)
                sub_paths = _parse_mapping_paths(ann_args)
                for prefix in class_prefixes:
                    for sub_path in sub_paths:
                        full_path = join_route_paths(prefix, sub_path)
                        params = _extract_java_params(sig, full_path)
                        for http_method in http_methods:
                            route_auth = list(combined_auth)
                            auth_ev_loc = f"{file_path}:{j + 1}"

                            # Apply SecurityFilterChain rules per HTTP method when matching
                            for rule in security_rules:
                                if (
                                    rule.http_method is not None
                                    and http_method != "ANY"
                                    and rule.http_method != http_method
                                ):
                                    continue
                                if _ant_pattern_matches(rule.pattern, full_path):
                                    if rule.auth_required:
                                        label = f"SecurityFilterChain:{rule.action}({rule.pattern})"
                                        if label not in route_auth:
                                            route_auth.append(label)
                                        if not combined_auth:
                                            auth_ev_loc = f"{rule.file}:{rule.line}"
                                    break

                            records.append(
                                _JavaRouteRecord(
                                    route=ExtractedRoute(
                                        method=http_method,
                                        path=full_path,
                                        handler=f"{cls_name}.{method_name}",
                                        file=file_path,
                                        line=j + 1,
                                        framework="spring_mvc",
                                        auth_required=bool(route_auth),
                                        auth_middlewares=tuple(route_auth),
                                        path_params=params["path_params"],
                                        query_params=params["query_params"],
                                        body_params=params["body_params"],
                                        header_params=params["header_params"],
                                    ),
                                    class_name=cls_name,
                                    method_name=method_name,
                                    start_line=j + 1,
                                    end_line=method_end,
                                    field_types=dict(field_types),
                                    auth_evidence_location=auth_ev_loc,
                                    permission_annotations=tuple(combined_perm_anns),
                                )
                            )
        idx = body_end_idx

    return records


def extract_spring_routes(
    text: str,
    file_path: str,
    *,
    security_rules: list[SecurityMatcherRule] | None = None,
) -> list[ExtractedRoute]:
    """Public helper returning extracted Spring MVC routes from a single Java file."""
    return [
        rec.route
        for rec in _extract_spring_route_records(text, file_path, security_rules or [])
    ]


def _sinks_in_range(
    file_path: str,
    start_line: int,
    end_line: int,
    sinks: list[tuple[SecurityNode, str, int]],
) -> list[tuple[SecurityNode, str, int]]:
    return [
        sink
        for sink in sinks
        if files_match(file_path, sink[1]) and start_line <= sink[2] <= end_line
    ]


def _candidate_java_impl_classes(
    target_type: str,
    methods_by_class: dict[str, list[JavaMethod]],
) -> list[str]:
    """Return concrete Java class names matching an interface or class name.

    Supports exact class match, ``<Type>Impl`` (``OrderService -> OrderServiceImpl``),
    and ``I<Name> -> <Name>Impl`` (``ISysNoticeService -> SysNoticeServiceImpl``).
    """
    candidates: list[str] = [target_type]
    if f"{target_type}Impl" in methods_by_class:
        candidates.append(f"{target_type}Impl")
    if len(target_type) > 2 and target_type[0] == "I" and target_type[1].isupper():
        stripped = target_type[1:]
        for alt in (stripped, f"{stripped}Impl"):
            if alt in methods_by_class and alt not in candidates:
                candidates.append(alt)
    return candidates


def _resolve_one_hop_java_callees(
    snippet: str,
    owner_class: str,
    owner_method: str,
    field_types: dict[str, str],
    methods_by_class: dict[str, list[JavaMethod]],
) -> list[JavaMethod]:
    """Resolve 1-hop same-class helpers, injected Service/Repository calls, and static helpers."""
    callees: list[JavaMethod] = []
    seen: set[tuple[str, int]] = set()

    # 1. Member calls on injected fields or static utility classes:
    #    orderService.findById(...) or HttpUtils.sendGet(...)
    for match in _MEMBER_CALL_RE.finditer(snippet):
        obj = match.group("obj")
        called_method = match.group("method")
        if called_method in _JAVA_KEYWORDS:
            continue
        target_type = field_types.get(obj)
        if not target_type and obj in methods_by_class:
            target_type = obj
        if not target_type:
            continue
        for cls_name in _candidate_java_impl_classes(target_type, methods_by_class):
            for jm in methods_by_class.get(cls_name, ()):
                if jm.name == called_method:
                    key = (jm.file, jm.start_line)
                    if key not in seen:
                        seen.add(key)
                        callees.append(jm)

    # 2. Direct same-class helper calls: buildQuery(...)
    for match in _DIRECT_CALL_RE.finditer(snippet):
        called_method = match.group("method")
        if called_method in _JAVA_KEYWORDS or called_method == owner_method:
            continue
        for jm in methods_by_class.get(owner_class, ()):
            if jm.name == called_method:
                key = (jm.file, jm.start_line)
                if key not in seen:
                    seen.add(key)
                    callees.append(jm)

    return callees


def _resolve_java_callees_multi_hop(
    root_snippet: str,
    owner_class: str,
    owner_method: str,
    root_field_types: dict[str, str],
    fields_by_class: dict[str, dict[str, str]],
    methods_by_class: dict[str, list[JavaMethod]],
    source_lines_by_file: dict[str, list[str]],
    *,
    max_hops: int = 4,
) -> list[JavaMethod]:
    """Resolve reachable Java callees via bounded BFS (Controller -> Service -> Helper)."""
    discovered: list[JavaMethod] = []
    visited: set[tuple[str, int]] = set()
    frontier: list[tuple[str, str, str, dict[str, str]]] = [
        (root_snippet, owner_class, owner_method, root_field_types)
    ]

    for _hop in range(max_hops):
        if not frontier:
            break
        next_frontier: list[tuple[str, str, str, dict[str, str]]] = []
        for snippet, cls_name, meth_name, ftypes in frontier:
            hop_callees = _resolve_one_hop_java_callees(
                snippet,
                cls_name,
                meth_name,
                ftypes,
                methods_by_class,
            )
            for callee in hop_callees:
                key = (callee.file, callee.start_line)
                if key in visited:
                    continue
                visited.add(key)
                discovered.append(callee)
                callee_lines = source_lines_by_file.get(callee.file, ())
                if callee_lines:
                    callee_snippet = "\n".join(callee_lines[callee.start_line - 1 : callee.end_line])
                    callee_fields = fields_by_class.get(callee.class_name, {})
                    next_frontier.append(
                        (callee_snippet, callee.class_name, callee.name, callee_fields)
                    )
        frontier = next_frontier

    return discovered


class JavaSpringEndpointExtractor:
    """Zero-dependency Spring Boot / Spring MVC endpoint, auth, and ``CALLS`` extractor."""

    language: str = "java"
    file_suffixes: tuple[str, ...] = (".java",)

    def extract(
        self,
        source_texts: dict[str, str],
        sinks: list[tuple[SecurityNode, str, int]],
        *,
        service: str,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        security_rules: list[SecurityMatcherRule] = []
        methods_by_class: dict[str, list[JavaMethod]] = {}
        fields_by_class: dict[str, dict[str, str]] = {}
        source_lines_by_file: dict[str, list[str]] = {}

        for rel_label, text in source_texts.items():
            source_lines_by_file[rel_label] = text.splitlines()
            security_rules.extend(extract_security_matcher_rules(text, rel_label))
            for jm in extract_java_methods(text, rel_label):
                methods_by_class.setdefault(jm.class_name, []).append(jm)
            for cls_name, ftypes in extract_java_class_fields(text).items():
                fields_by_class.setdefault(cls_name, {}).update(ftypes)

        records: list[_JavaRouteRecord] = []
        for rel_label, text in source_texts.items():
            records.extend(_extract_spring_route_records(text, rel_label, security_rules))

        if not records:
            return [], []

        nodes_by_id: dict[str, SecurityNode] = {}
        auth_nodes_by_id: dict[str, SecurityNode] = {}
        edges: list[SecurityEdge] = []
        seen_edges: set[tuple[str, str, str]] = set()

        for rec in records:
            route = rec.route
            http_method = route.method.lower()
            base_endpoint_id = f"ep:{http_method}:{route.path}"
            endpoint_id = (
                f"{base_endpoint_id}@{route.file}:{route.line}"
                if base_endpoint_id in nodes_by_id
                else base_endpoint_id
            )

            handler_sinks = _sinks_in_range(route.file, rec.start_line, rec.end_line, sinks)
            seen_sink_ids = {s[0].node_id for s in handler_sinks}

            src_lines = source_lines_by_file.get(route.file, [])
            snippet = "\n".join(src_lines[rec.start_line - 1 : rec.end_line])
            callees = _resolve_java_callees_multi_hop(
                snippet,
                rec.class_name,
                rec.method_name,
                rec.field_types,
                fields_by_class,
                methods_by_class,
                source_lines_by_file,
            )
            for callee in callees:
                for sink_tuple in _sinks_in_range(callee.file, callee.start_line, callee.end_line, sinks):
                    if sink_tuple[0].node_id not in seen_sink_ids:
                        seen_sink_ids.add(sink_tuple[0].node_id)
                        handler_sinks.append(sink_tuple)

            param_attrs: dict[str, list[str]] = {}
            if route.path_params:
                param_attrs["path_params"] = list(route.path_params)
            if route.query_params:
                param_attrs["query_params"] = list(route.query_params)
            if route.body_params:
                param_attrs["body_params"] = list(route.body_params)
            if route.header_params:
                param_attrs["header_params"] = list(route.header_params)

            attrs: dict[str, object] = {
                "method": route.method,
                "path": route.path,
                "service": service,
                "framework": route.framework,
                "language": "java",
                "file": route.file,
                "line": route.line,
                "handler": route.handler,
                "handler_file": route.file,
                "handler_start_line": rec.start_line,
                "handler_end_line": rec.end_line,
                "auth_required": route.auth_required,
                **({"auth_middlewares": list(route.auth_middlewares)} if route.auth_middlewares else {}),
                **(
                    {"permission_annotations": list(rec.permission_annotations)}
                    if rec.permission_annotations
                    else {}
                ),
                **param_attrs,
            }

            nodes_by_id[endpoint_id] = SecurityNode(
                node_id=endpoint_id,
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name=f"{route.method} {route.path}",
                attributes=attrs,
                project_id=project_id,
                evidence=(
                    Evidence(
                        source="java-spring-extractor",
                        location=f"{route.file}:{route.line}",
                        summary=f"Spring MVC route {route.method} {route.path} -> {route.handler}",
                    ),
                ),
            )

            if route.auth_middlewares:
                ev_file, ev_line_str = (
                    rec.auth_evidence_location.rsplit(":", 1)
                    if ":" in rec.auth_evidence_location
                    else (route.file, str(route.line))
                )
                ev_line = int(ev_line_str) if ev_line_str.isdigit() else route.line
                emit_auth_guard_nodes_and_edges(
                    endpoint_id=endpoint_id,
                    route_path=route.path,
                    auth_middlewares=route.auth_middlewares,
                    source_name="java-spring-extractor",
                    file_path=ev_file,
                    line=ev_line,
                    project_id=project_id,
                    auth_nodes_by_id=auth_nodes_by_id,
                    edges=edges,
                    seen_edges=seen_edges,
                )

            for sink_node, sink_file, sink_line in handler_sinks:
                edge_key = (endpoint_id, sink_node.node_id, RelationType.CALLS.value)
                if edge_key in seen_edges:
                    continue
                seen_edges.add(edge_key)
                edges.append(
                    SecurityEdge(
                        source_id=endpoint_id,
                        target_id=sink_node.node_id,
                        relation=RelationType.CALLS,
                        evidence=(
                            Evidence(
                                source="java-spring-extractor",
                                location=f"{sink_file}:{sink_line}",
                                summary=(
                                    f"{route.method} {route.path} handler "
                                    f"{route.handler} reaches sink {sink_node.node_id}"
                                ),
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )

        return [*nodes_by_id.values(), *auth_nodes_by_id.values()], edges


__all__ = [
    "JavaMethod",
    "JavaSpringEndpointExtractor",
    "SecurityMatcherRule",
    "extract_java_methods",
    "extract_security_matcher_rules",
    "extract_spring_routes",
]
