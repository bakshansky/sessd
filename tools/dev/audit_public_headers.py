#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Audit every public type and function in include/sessd.

The checker is intentionally conservative: it parses top-level declarations,
not C expressions. It is a completeness gate, not a replacement for Doxygen:

* every function declaration must have a Doxygen block, an @param for every
    named argument, and @return unless it returns void;
* every function must have exactly one non-static definition in src/, clients/,
    or tools/, with the same normalized parameter types;
* every public struct/enum definition must have a Doxygen block, every enum
    value must be mentioned, and structs with pointer fields must state ownership;
* numeric literals outside #define/enum/array dimensions are flagged.
"""

from __future__ import annotations

import argparse
import glob
import re
import sys
from dataclasses import dataclass, field


HEADER_GLOB = "include/sessd/*.h"
SOURCE_GLOBS = ("src/**/*.c", "clients/**/*.c", "tools/**/*.c")
OWNERSHIP_WORDS = (
    "borrow",
    "owned",
    "caller",
    "callee",
    "free",
    "allocat",
    "static",
)


@dataclass
class Function:
    path: str
    line: int
    name: str
    declaration: str
    args: list[str]
    arg_names: list[str]
    arg_types: list[str]
    doc: str
    problems: list[str] = field(default_factory=list)


@dataclass
class Type:
    path: str
    line: int
    kind: str
    name: str
    body: str
    doc: str
    enum_values: list[str] = field(default_factory=list)
    pointer_fields: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    opaque: bool = False


def doc_blocks(lines: list[str]) -> dict[int, tuple[int, str]]:
    """Collect Doxygen blocks together with their end line, so a caller can
    tell whether a block still belongs to the declaration right after it.
    """
    blocks: dict[int, tuple[int, str]] = {}
    index = 0
    while index < len(lines):
        if lines[index].strip().startswith("/**"):
            start = index
            text = [lines[index]]
            while "*/" not in text[-1] and index + 1 < len(lines):
                index += 1
                text.append(lines[index])
            blocks[start] = (index, "\n".join(text))
        index += 1
    return blocks


def preceding_doc(blocks: dict[int, tuple[int, str]], lines: list[str], line_index: int) -> str:
    # Only blank lines may sit between a Doxygen block and its declaration;
    # this code assume that rule, otherwise the block for the previous struct
    # would get reused for a following forward declaration.
    candidates = [start for start, (end, _) in blocks.items() if end < line_index]
    if not candidates:
        return ""
    start = max(candidates)
    end, text = blocks[start]
    if any(lines[index].strip() for index in range(end + 1, line_index)):
        return ""
    return text


def split_top_level(text: str) -> list[str]:
    result: list[str] = []
    current: list[str] = []
    depth = 0
    for character in text:
        if character in "([{":
            depth += 1
        elif character in ")]}":
            depth -= 1
        if character == "," and depth == 0:
            result.append("".join(current))
            current = []
        else:
            current.append(character)
    if "".join(current).strip():
        result.append("".join(current))
    return result


def argument_parts(argument: str) -> tuple[str, str]:
    text = re.sub(r"\s+", " ", argument.strip())
    text = re.sub(r"\[[^\]]*\]$", "", text).strip()
    match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", text)
    if match is None:
        return text, ""
    name = match.group(1)
    type_text = text[: match.start()].strip()
    type_text = type_text.replace(" *", "*").replace("* ", "*")
    return type_text, name


def function_problems(
    doc: str, arg_names: list[str], arg_types: list[str], return_type: str
) -> list[str]:
    problems: list[str] = []
    if not doc:
        problems.append("missing Doxygen block")
        return problems
    params = re.findall(r"@param\s+([A-Za-z_][A-Za-z0-9_]*)", doc)
    for name in arg_names:
        if name not in params:
            problems.append(f"missing @param {name}")
    for name in params:
        if name not in arg_names:
            problems.append(f"@param {name} has no argument")
    returns_void = return_type.strip().startswith("void ") and "*" not in return_type
    if not returns_void and "@return" not in doc and "@retval" not in doc:
        problems.append("missing @return")
    allocates = any(arg_type.endswith("**") for arg_type in arg_types)
    stripped_return = return_type.strip()
    if stripped_return.endswith("*") and not stripped_return.startswith("const "):
        allocates = True
    if allocates and not any(
        word in doc.lower()
        for word in ("free", "destroy", "owned", "caller", "allocated", "released")
    ):
        problems.append("allocates memory but does not say who frees it")
    return problems


def parse_headers() -> tuple[list[Function], list[Type]]:
    functions: list[Function] = []
    types: list[Type] = []
    for path in sorted(glob.glob(HEADER_GLOB)):
        lines = open(path, encoding="utf-8").read().splitlines()
        blocks = doc_blocks(lines)
        index = 0
        depth = 0
        while index < len(lines):
            line = lines[index]
            stripped = line.strip()
            if stripped.startswith("/**") or stripped.startswith("/*"):
                while "*/" not in lines[index] and index + 1 < len(lines):
                    index += 1
                index += 1
                continue
            if stripped.startswith("//"):
                index += 1
                continue
            if stripped.startswith("#"):
                while lines[index].rstrip().endswith("\\") and index + 1 < len(lines):
                    index += 1
                index += 1
                continue

            type_match = re.match(
                r"^(typedef\s+)?(struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)?\s*\{",
                stripped,
            )
            opaque_match = re.match(r"^(struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", stripped)
            if depth == 0 and opaque_match:
                doc = preceding_doc(blocks, lines, index)
                item = Type(
                    path,
                    index + 1,
                    opaque_match.group(1),
                    opaque_match.group(2),
                    "",
                    doc,
                    opaque=True,
                )
                if not doc:
                    item.problems.append("missing Doxygen block")
                types.append(item)
                index += 1
                continue
            if depth == 0 and type_match:
                start = index
                kind = type_match.group(2)
                name = type_match.group(3) or ""
                body_lines = [line]
                brace_depth = line.count("{") - line.count("}")
                while brace_depth > 0 and index + 1 < len(lines):
                    index += 1
                    body_lines.append(lines[index])
                    brace_depth += lines[index].count("{") - lines[index].count("}")
                # Anonymous "struct { ... } name;" puts the typedef name after
                # the closing brace, so keep reading until the semicolon.
                while index + 1 < len(lines) and ";" not in body_lines[-1]:
                    index += 1
                    body_lines.append(lines[index])
                joined = "\n".join(body_lines)
                if not name:
                    tail = re.search(r"}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;", joined)
                    if tail:
                        name = tail.group(1)
                body = joined[joined.find("{") + 1 : joined.rfind("}")]
                enum_values: list[str] = []
                if kind == "enum":
                    for raw in split_top_level(body):
                        value = raw.strip()
                        if not value or value.startswith("#"):
                            continue
                        constant = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", value)
                        if constant:
                            enum_values.append(constant.group(1))
                pointer_fields: list[str] = []
                if kind == "struct":
                    for body_line in body.splitlines():
                        if "*" not in body_line or "(*" in body_line:
                            continue
                        field_match = re.search(
                            r"\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*;",
                            body_line,
                        )
                        if field_match:
                            pointer_fields.append(field_match.group(1))
                doc = preceding_doc(blocks, lines, start)
                item = Type(path, start + 1, kind, name, body, doc, enum_values, pointer_fields)
                if not doc:
                    item.problems.append("missing Doxygen block")
                for value in enum_values:
                    suffix = value.rsplit("_", 1)[-1]
                    if value not in doc and suffix not in doc:
                        item.problems.append(f"enum value {value} not described")
                if pointer_fields and not any(word in doc.lower() for word in OWNERSHIP_WORDS):
                    item.problems.append(
                        "pointer fields lack ownership wording: " + ", ".join(pointer_fields)
                    )
                types.append(item)
                index += 1
                continue

            if depth == 0 and stripped and not stripped.startswith("typedef"):
                start = index
                declaration_lines = [line]
                semi_depth = line.count("{") - line.count("}")
                while not (semi_depth == 0 and ";" in declaration_lines[-1]):
                    if index + 1 >= len(lines):
                        break
                    index += 1
                    declaration_lines.append(lines[index])
                    semi_depth += lines[index].count("{") - lines[index].count("}")
                declaration = " ".join(part.strip() for part in declaration_lines)
                declaration = re.sub(r"SESSD_PRINTF_FORMAT\([^)]*\)", "", declaration)
                open_paren = declaration.find("(")
                if open_paren > 0 and ")" in declaration:
                    before = declaration[:open_paren].strip()
                    name_match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", before)
                    if name_match and "=" not in before:
                        name = name_match.group(1)
                        args_text = declaration[declaration.find("(") + 1 : declaration.rfind(")")]
                        args = [] if args_text.strip() in ("", "void") else split_top_level(args_text)
                        parsed = [argument_parts(argument) for argument in args]
                        arg_types = [item[0] for item in parsed]
                        arg_names = [item[1] for item in parsed if item[1]]
                        doc = preceding_doc(blocks, lines, start)
                        item = Function(
                            path,
                            start + 1,
                            name,
                            declaration,
                            args,
                            arg_names,
                            arg_types,
                            doc,
                        )
                        item.problems.extend(
                            function_problems(doc, arg_names, arg_types, before)
                        )
                        functions.append(item)
                index += 1
                continue

            depth += line.count("{") - line.count("}")
            index += 1
    return functions, types


def strip_c_comments(text: str) -> str:
    """Replace comment bytes with spaces so offsets and newlines are stable.

    Definition regexes must not match parentheses or braces inside a Doxygen
    block: a comment such as "consume queued events, bounded.**Iterations are
    capped at X" would otherwise be captured as function arguments.
    """
    return re.sub(
        r"/\*.*?\*/|//[^\n]*",
        lambda match: "".join("\n" if char == "\n" else " " for char in match.group(0)),
        text,
        flags=re.S,
    )


def source_definitions() -> dict[str, tuple[str, list[str]]]:
    definitions: dict[str, tuple[str, list[str]]] = {}
    for pattern in SOURCE_GLOBS:
        for path in glob.glob(pattern, recursive=True):
            source = strip_c_comments(open(path, encoding="utf-8").read())
            for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*?)\)\s*\{", source, re.S):
                name = match.group(1)
                prefix = source[max(0, match.start() - 80) : match.start()]
                if re.search(r"\bstatic\b[^;{}]*$", prefix):
                    continue
                args_text = match.group(2)
                args = [] if args_text.strip() in ("", "void") else split_top_level(args_text)
                arg_types = [argument_parts(argument)[0] for argument in args]
                definitions[name] = (path, arg_types)
    return definitions


def strip_comments_and_defines(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"SESSD_PRINTF_FORMAT\([^)]*\)", "", text)
    lines: list[str] = []
    in_enum = 0
    in_preprocessor = False
    for line in text.splitlines():
        if in_preprocessor:
            in_preprocessor = line.rstrip().endswith("\\")
            continue
        if re.match(r"\s*#", line):
            in_preprocessor = line.rstrip().endswith("\\")
            continue
        if re.search(r"\benum\b[^;{]*\{", line):
            in_enum += line.count("{")
            continue
        if in_enum:
            in_enum += line.count("{") - line.count("}")
            continue
        lines.append(line)
    return "\n".join(lines)


def magic_numbers() -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    for path in sorted(glob.glob(HEADER_GLOB)):
        raw = open(path, encoding="utf-8").read()
        cleaned = strip_comments_and_defines(raw)
        for number, line in enumerate(cleaned.splitlines(), start=1):
            for match in re.finditer(r"(?<![A-Za-z0-9_])(-?\d+)(?:[uUlL]+)?\b", line):
                value = int(match.group(1))
                if value in (0, 1, -1):
                    continue
                findings.append((path, line, match.group(0)))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    functions, types = parse_headers()
    defined_names = {item.name for item in types if not item.opaque}
    opaque: dict[str, Type] = {}
    for item in types:
        if not item.opaque or item.name in defined_names:
            continue
        previous = opaque.get(item.name)
        if previous is None or (not previous.doc and item.doc):
            opaque[item.name] = item
    types = [item for item in types if not item.opaque] + list(opaque.values())
    definitions = source_definitions()

    function_failures: list[str] = []
    for function in functions:
        if function.name not in definitions:
            function.problems.append("no non-static definition found")
        else:
            path, arg_types = definitions[function.name]
            if arg_types != function.arg_types:
                function.problems.append(
                    f"argument types differ from {path}: "
                    f"decl={function.arg_types} def={arg_types}"
                )
        if function.problems:
            for problem in function.problems:
                function_failures.append(
                    f"{function.path}:{function.line}: {function.name}: {problem}"
                )

    type_failures: list[str] = []
    for item in types:
        if item.problems:
            for problem in item.problems:
                type_failures.append(f"{item.path}:{item.line}: {item.kind} {item.name}: {problem}")

    magic = magic_numbers()

    documented_functions = sum(1 for item in functions if not item.problems)
    owned_structs = [item for item in types if item.kind == "struct" and item.pointer_fields]
    owned_documented = [item for item in owned_structs if not item.problems]

    print(f"public functions: {len(functions)}")
    print(f"functions with complete Doxygen and matching definition: {documented_functions}")
    print(f"public structs: {sum(1 for item in types if item.kind == 'struct')}")
    print(f"public enums: {sum(1 for item in types if item.kind == 'enum')}")
    print(
        "structs with pointer fields and ownership wording: "
        f"{len(owned_documented)}/{len(owned_structs)}"
    )
    print(f"magic numeric literals outside #define/enum: {len(magic)}")

    if args.verbose:
        for item in functions:
            print(f"FUNCTION {item.path}:{item.line} {item.name}({', '.join(item.arg_types)})")
        for item in types:
            print(f"{item.kind.upper()} {item.path}:{item.line} {item.name}")

    for failure in function_failures:
        print("FAIL " + failure)
    for failure in type_failures:
        print("FAIL " + failure)
    for path, line, number in magic:
        print(f"FAIL {path}:{line}: magic number {number}")

    failures = len(function_failures) + len(type_failures) + len(magic)
    print(f"RESULT: {'PASS' if failures == 0 else 'FAIL'} ({failures} findings)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
