#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Docs <-> code consistency gate for sessd (stdlib only).

Seven checks keep the hand-written documentation honest against the code that
actually implements it:

    T1  configuration keys and defaults      (config.c, config.h, docs)
    T2  SIGHUP reloadable / restart-only     (main.c, configuration.md)
    T3  CLI option surface                   (man pages, client/cli usage())
    T4  Varlink method set                   (IDL, methods[])
    T5  Varlink error declarations           (IDL, src/, clients/)
    T6  api_version constants                (headers, man, pam.md, IDL)
    T7  package version numbers              (meson.build, man, README)

Each check reports machine-checkable PASS / WARN / FAIL lines. Any FAIL makes
the process exit 1; WARN lines are advisory and do not affect the exit status.
Run from anywhere:

    python3 tests/unit/test_docs_contract.py [REPO_ROOT]

A missing file is a FAIL, never an exception that hides the rest of the report.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) > 1:
    ROOT = Path(sys.argv[1]).resolve()


class Report:
    """Collect ordered, machine-checkable PASS/WARN/FAIL records."""

    LEVELS = {"PASS": 0, "WARN": 1, "FAIL": 2}

    def __init__(self):
        self.items = []

    def ok(self, tag, message, details=()):
        self.items.append(("PASS", tag, message, list(details)))

    def warn(self, tag, message, details=()):
        self.items.append(("WARN", tag, message, list(details)))

    def fail(self, tag, message, details=()):
        self.items.append(("FAIL", tag, message, list(details)))

    def emit(self):
        def order(item):
            level, tag = item[0], item[1]
            match = re.search(r"T(\d+)", tag)
            return (int(match.group(1)) if match else 99, tag, self.LEVELS[level])

        counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
        for level, tag, message, details in sorted(self.items, key=order):
            counts[level] += 1
            print(f"{level} {tag}: {message}")
            for detail in details:
                print(f"    - {detail}")
        print(
            "RESULT: {} PASS, {} WARN, {} FAIL".format(
                counts["PASS"], counts["WARN"], counts["FAIL"]
            )
        )
        return 1 if counts["FAIL"] else 0


def read(rel):
    """Return UTF-8 text for a repository-relative path, or None if absent."""
    path = ROOT / rel
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def brace_block(text, start):
    """Return the {...} block starting at the first '{' at or after start."""
    opening = text.find("{", start)
    if opening < 0:
        return ""
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[opening : index + 1]
    return ""


def function_body(text, name):
    """Return the definition body of a C function (first occurrence wins)."""
    start = text.find(name + "(")
    if start < 0:
        return ""
    return brace_block(text, start)


def config_fields(text):
    """Field names declared in struct sessd_config, used to filter -> access."""
    match = re.search(r"struct sessd_config\s*\{(.*?)\n\};", text, re.S)
    if match is None:
        return set()
    return set(
        re.findall(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;", match.group(1))
    )


def fields_used(body, universe):
    """Config fields referenced via ->field or .field inside a C body."""
    used = set()
    for left, right in re.findall(r"->([A-Za-z_]\w*)|\.([A-Za-z_]\w*)", body):
        name = left or right
        if name in universe:
            used.add(name)
    return used


def strip_roff(text):
    """Turn roff option markup into plain text (\\-\\-help -> --help)."""
    text = text.replace("\\-", "-")
    text = re.sub(r"\\f[BIRPV]", "", text)
    text = text.replace("\\(bu", "*").replace("\\&", "").replace('\\"', "")
    text = re.sub(r"\\[A-Za-z]", "", text)
    return text


def man_options(text):
    """Option tokens from the SYNOPSIS and OPTIONS sections of a man page."""
    lines = text.splitlines()
    kept = []
    inside = False
    for line in lines:
        if re.match(r"\.SH\s+(SYNOPSIS|OPTIONS)\b", line):
            inside = True
            continue
        if inside and re.match(r"\.SH\s", line):
            inside = False
        if inside:
            kept.append(line)
    plain = strip_roff("\n".join(kept))
    return set(re.findall(r"(?<![A-Za-z0-9_])--?[A-Za-z][A-Za-z0-9-]*", plain))


def c_usage_options(text):
    """Option tokens from double-quoted string literals in a C source file."""
    literals = "\n".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text))
    return set(re.findall(r"(?<![A-Za-z0-9_])--?[A-Za-z][A-Za-z0-9-]*", literals))


def between(text, start_marker, end_marker):
    start = text.find(start_marker)
    if start < 0:
        return ""
    end = text.find(end_marker, start + len(start_marker))
    return text[start : end if end >= 0 else len(text)]


def normalize_default(value):
    """Fold a C macro / markdown default into a comparable token."""
    value = value.strip().strip('"')
    if re.fullmatch(r"\d+[uUlL]*", value):
        value = re.sub(r"[uUlL]+$", "", value)
    aliases = {
        "LOG_ERR": "error",
        "LOG_WARNING": "warn",
        "LOG_INFO": "info",
        "LOG_DEBUG": "debug",
        "SESSD_LIVE_STATE_AUTO": "auto",
        "SESSD_LIVE_STATE_SYSTEMD": "enabled",
        "SESSD_LIVE_STATE_STANDALONE": "disabled",
    }
    return aliases.get(value, value)


def first_int(text, pattern, label, report, tag):
    match = re.search(pattern, text)
    if match is None:
        report.fail(tag, "cannot parse " + label)
        return None
    return int(match.group(1))


def test_t1_config(report):
    tag = "T1 config"
    md = read("docs/usage/configuration.md")
    source = read("src/config.c")
    header = read("include/sessd/config.h")
    man = read("docs/man/sessd.conf.5")
    if None in (md, source, header, man):
        missing = [
            rel
            for rel, value in (
                ("docs/usage/configuration.md", md),
                ("src/config.c", source),
                ("include/sessd/config.h", header),
                ("docs/man/sessd.conf.5", man),
            )
            if value is None
        ]
        report.fail(tag, "missing source file(s)", missing)
        return

    rows = re.findall(r"^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|", md, re.M)
    doc_keys = [key for key, _ in rows]
    doc_defaults = dict(rows)
    code_keys = set(re.findall(r'sessd_strcasecmp\(\s*key\s*,\s*"([^"]+)"', source))
    man_keys = set(
        re.findall(r"^\.BI\s+([A-Za-z_]\w*)\s+\"\s*=\s*\"", man, re.M)
    )

    if len(doc_keys) == len(code_keys) and set(doc_keys) == code_keys:
        report.ok(tag, f"{len(doc_keys)} documented keys == {len(code_keys)} code keys")
    else:
        report.fail(
            tag,
            "markdown table keys differ from sessd_strcasecmp(key, ...)",
            [
                f"only in docs: {sorted(set(doc_keys) - code_keys)}",
                f"only in code: {sorted(code_keys - set(doc_keys))}",
            ],
        )

    if man_keys == set(doc_keys):
        report.ok(tag, f"man sessd.conf(5) keys == markdown keys ({len(man_keys)})")
    else:
        report.fail(
            tag,
            "sessd.conf(5) key set differs from configuration.md",
            [
                f"only in man: {sorted(man_keys - set(doc_keys))}",
                f"only in markdown: {sorted(set(doc_keys) - man_keys)}",
            ],
        )

    macros = dict(
        re.findall(
            r"^\s*#define\s+(SESSD_CONFIG_DEFAULT_[A-Z0-9_]+)\s+(.+?)\s*$",
            header,
            re.M,
        )
    )
    checked = 0
    for macro, raw_value in sorted(macros.items()):
        key = macro[len("SESSD_CONFIG_DEFAULT_") :].lower()
        if key not in doc_defaults:
            report.warn(tag, f"macro {macro} has no markdown table row")
            continue
        expected = normalize_default(doc_defaults[key])
        actual = normalize_default(raw_value)
        checked += 1
        if expected == actual:
            report.ok(tag, f"default {key}: docs '{expected}' == {macro} '{actual}'")
        else:
            report.fail(tag, f"default mismatch for {key}", [f"docs={expected}", f"{macro}={actual}"])

    no_macro = sorted(
        key
        for key in doc_keys
        if "SESSD_CONFIG_DEFAULT_" + key.upper() not in macros
    )
    if no_macro:
        report.warn(
            tag,
            f"{len(no_macro)} documented key(s) have no SESSD_CONFIG_DEFAULT_* macro",
            [f"{key} (literal default in set_defaults())" for key in no_macro],
        )
    if checked == 0:
        report.fail(tag, "no SESSD_CONFIG_DEFAULT_* macro could be cross-checked")


def test_t2_reload(report):
    tag = "T2 reload"
    md = read("docs/usage/configuration.md")
    source = read("src/main.c")
    header = read("include/sessd/config.h")
    if None in (md, source, header):
        report.fail(tag, "missing source file(s)")
        return

    universe = config_fields(header)
    restart_body = function_body(source, "keep_restart_only_config")
    runtime_body = function_body(source, "apply_runtime_reload")
    shadow_body = function_body(source, "prepare_shadow_reload")
    if not restart_body or not runtime_body:
        report.fail(
            tag,
            "cannot locate keep_restart_only_config()/apply_runtime_reload() in main.c",
        )
        return

    code_restart = fields_used(restart_body, universe)
    code_runtime = fields_used(runtime_body, universe)
    code_shadow = fields_used(shadow_body, universe)

    runtime_text = between(
        md,
        "The following keys are applied at runtime:",
        "These keys are restart-only",
    )
    restart_text = between(
        md,
        "These keys are restart-only and a changed value is ignored with a warning:",
        "If the new file cannot be parsed",
    )
    runtime_tokens = re.findall(r"`([^`]+)`", runtime_text)
    restart_tokens = re.findall(r"`([^`]+)`", restart_text)

    def fields_from(tokens):
        fields = set()
        for token in tokens:
            if "." in token:
                fields.add("shadow_" + token.split(".", 1)[1])
            else:
                fields.add(token)
        return fields

    doc_runtime = fields_from(runtime_tokens)
    doc_restart = fields_from(restart_tokens)
    doc_shadow = {
        "shadow_" + token.split(".", 1)[1]
        for token in runtime_tokens
        if token.startswith("shadow.")
    }

    if doc_restart == code_restart:
        report.ok(tag, f"restart-only set matches ({len(code_restart)} fields)")
    else:
        report.fail(
            tag,
            "restart-only set differs from keep_restart_only_config()",
            [
                f"only in docs: {sorted(doc_restart - code_restart)}",
                f"only in code: {sorted(code_restart - doc_restart)}",
            ],
        )

    expected_runtime = doc_runtime
    actual_runtime = code_runtime | code_shadow
    if expected_runtime == actual_runtime:
        report.ok(
            tag,
            f"runtime-reloadable set matches ({len(actual_runtime)} fields)",
        )
    else:
        report.fail(
            tag,
            "reloadable set differs from reload functions in main.c",
            [
                f"only in docs: {sorted(expected_runtime - actual_runtime)}",
                f"only in code: {sorted(actual_runtime - expected_runtime)}",
            ],
        )

    general_runtime = doc_runtime - doc_shadow
    if general_runtime == code_runtime:
        report.ok(
            tag,
            "apply_runtime_reload() covers the documented [general] runtime keys",
        )
    else:
        report.fail(
            tag,
            "apply_runtime_reload() field set differs from documented [general] keys",
            [
                f"only in docs: {sorted(general_runtime - code_runtime)}",
                f"only in code: {sorted(code_runtime - general_runtime)}",
            ],
        )

    if doc_shadow:
        report.warn(
            tag,
            "shadow keys are reloadable but applied by prepare/commit_shadow_reload(), "
            "not apply_runtime_reload()",
            sorted(doc_shadow),
        )


def test_t3_cli(report):
    tag = "T3 cli"
    pairs = (
        ("docs/man/last2.1", "clients/last2.c"),
        ("docs/man/lastb2.1", "clients/lastb2.c"),
        ("docs/man/who2.1", "clients/who2.c"),
        ("docs/man/lastlog2.1", "clients/lastlog2.c"),
        ("docs/man/sessd.8", "src/cli.c"),
    )
    for man_rel, code_rel in pairs:
        man = read(man_rel)
        code = read(code_rel)
        if man is None or code is None:
            report.fail(tag, f"missing {man_rel} or {code_rel}")
            continue
        from_man = man_options(man)
        from_code = c_usage_options(code)
        if not from_man:
            report.fail(tag, f"no options parsed from {man_rel}")
        elif from_man == from_code:
            report.ok(tag, f"{man_rel} == {code_rel} ({len(from_man)} options)")
        else:
            report.fail(
                tag,
                f"option surface differs: {man_rel} vs {code_rel}",
                [
                    f"only in man: {sorted(from_man - from_code)}",
                    f"only in usage(): {sorted(from_code - from_man)}",
                ],
            )


def test_t4_methods(report):
    tag = "T4 methods"
    idl_files = ("docs/protocol.varlink", "docs/service.varlink")
    doc_methods = set()
    for rel in idl_files:
        text = read(rel)
        if text is None:
            report.fail(tag, "missing " + rel)
            continue
        match = re.search(r"^interface\s+([\w.]+)", text, re.M)
        if match is None:
            report.fail(tag, "no interface declaration in " + rel)
            continue
        interface = match.group(1)
        for name in re.findall(r"^method\s+([A-Za-z_]\w*)\s*\(", text, re.M):
            doc_methods.add(interface + "." + name)

    code = read("src/varlink/varlink_dispatch.c")
    if code is None:
        report.fail(tag, "missing src/varlink/varlink_dispatch.c")
        return
    block = re.search(r"methods\[\]\s*=\s*\{(.*?)\n\};", code, re.S)
    if block is None:
        report.fail(tag, "cannot parse methods[] in varlink_dispatch.c")
        return
    code_methods = set(re.findall(r'\{\s*"([^"]+)"\s*,', block.group(1)))

    if len(doc_methods) != 13:
        report.fail(tag, f"IDL declares {len(doc_methods)} methods, expected 13")
    elif doc_methods != code_methods:
        report.fail(
            tag,
            "IDL method set differs from methods[]",
            [
                f"only in IDL: {sorted(doc_methods - code_methods)}",
                f"only in methods[]: {sorted(code_methods - doc_methods)}",
            ],
        )
    else:
        report.ok(tag, f"{len(code_methods)} IDL methods == {len(code_methods)} dispatched methods")

    return doc_methods


def test_t5_errors(report, doc_methods):
    tag = "T5 errors"
    declared = {}
    for rel in ("docs/protocol.varlink", "docs/service.varlink"):
        text = read(rel)
        if text is None:
            report.fail(tag, "missing " + rel)
            continue
        match = re.search(r"^interface\s+([\w.]+)", text, re.M)
        if match is None:
            continue
        interface = match.group(1)
        for number, name in enumerate(
            re.findall(r"^error\s+([A-Za-z_]\w*)", text, re.M), 1
        ):
            # The daemon emits io.sessd.Error.<Name> while Varlink IDL
            # declares plain `error <Name>` inside interface io.sessd.
            qual = interface + (".Error." if interface == "io.sessd" else ".")
            declared[qual + name] = f"{rel} (error #{number})"

    method_names = {name.rsplit(".", 1)[1] for name in (doc_methods or set())}
    method_names.update({"GetInfo", "GetInterfaceDescription"})

    roots = (ROOT / "src", ROOT / "clients")
    referenced = {}
    pattern = re.compile(r"(?:io\.sessd\.Error|org\.varlink\.service)\.[A-Za-z]\w*")
    for root in roots:
        if not root.is_dir():
            report.warn(tag, f"directory not found: {root.name}/")
            continue
        for path in sorted(root.rglob("*")):
            if path.suffix not in (".c", ".h"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            rel = path.relative_to(ROOT).as_posix()
            for number, line in enumerate(text.splitlines(), 1):
                for fq in pattern.findall(line):
                    if fq.rsplit(".", 1)[1] in method_names:
                        continue  # a method reference, not an error
                    cleaned = line.replace(fq, "")
                    if re.search(r"error|queue", cleaned, re.I):
                        kind = "emitted"
                    elif "strcmp" in cleaned or "strstr" in cleaned:
                        kind = "consumed"
                    else:
                        kind = "referenced"
                    referenced.setdefault(fq, set()).add(f"{kind} {rel}:{number}")

    undeclared = sorted(set(referenced) - set(declared))
    io_declared = sum(1 for name in declared if name.startswith("io.sessd.Error."))
    io_referenced = sum(1 for name in referenced if name.startswith("io.sessd.Error."))

    if undeclared:
        report.fail(
            tag,
            f"io.sessd.Error.*: {io_declared} declared / {io_referenced} referenced; "
            f"{len(undeclared)} referenced error(s) have no 'error ...' declaration",
            [
                f"{name} [{'; '.join(sorted(referenced[name]))}]"
                for name in undeclared
            ],
        )
    else:
        report.ok(
            tag,
            f"all {len(referenced)} referenced error(s) are declared in the IDL",
        )

    unused = sorted(set(declared) - set(referenced))
    if unused:
        report.warn(
            tag,
            f"{len(unused)} declared error(s) are never referenced by src/ or clients/",
            [f"{name} ({declared[name]})" for name in unused],
        )


def test_t6_api_version(report):
    tag = "T6 api_version"
    varlink_h = read("include/sessd/varlink.h")
    pam_h = read("include/sessd/pam_sessd.h")
    man = read("docs/man/pam_sessd.8")
    pam_md = read("docs/usage/pam.md")
    service = read("docs/service.varlink")
    sources = {
        "SESSD_VARLINK_API_VERSION": varlink_h,
        "SESSD_PAM_REQUIRED_API_VERSION": pam_h,
    }
    values = {}
    for name, text in sources.items():
        if text is None:
            report.fail(tag, "missing source for " + name)
            continue
        values[name] = first_int(
            text,
            r"#define\s+" + name + r"\s+(\d+)",
            name,
            report,
            tag,
        )

    if man is None:
        report.fail(tag, "missing docs/man/pam_sessd.8")
    else:
        values["pam_sessd.8"] = first_int(
            man, r"api_version[=\s]+(\d+)", "pam_sessd.8 api_version", report, tag
        )
    if pam_md is None:
        report.fail(tag, "missing docs/usage/pam.md")
    else:
        values["pam.md"] = first_int(
            pam_md, r"api_version[=\s`]+(\d+)", "pam.md api_version", report, tag
        )
    if service is None:
        report.fail(tag, "missing docs/service.varlink")
    else:
        joined = " ".join(service.splitlines()).replace("#", " ")
        values["service.varlink"] = first_int(
            joined,
            r"version\s+(\d+)\s+is\s+the\s+first\s+protocol\s+version",
            "service.varlink api_version",
            report,
            tag,
        )

    present = {name: value for name, value in values.items() if value is not None}
    if len(present) == 5 and len(set(present.values())) == 1:
        report.ok(
            tag,
            f"all 5 api_version sources agree on {next(iter(set(present.values())))}",
        )
    else:
        report.fail(
            tag,
            "api_version constants disagree with documentation",
            [f"{name}={value}" for name, value in sorted(present.items())],
        )


def test_t7_versions(report):
    tag = "T7 version"
    meson = read("meson.build")
    if meson is None:
        report.fail(tag, "missing meson.build")
        return
    match = re.search(r"\bversion\s*:\s*'([^']+)'", meson)
    if match is None:
        report.fail(tag, "cannot parse project version from meson.build")
        return
    expected = match.group(1)

    man_versions = {}
    for path in sorted((ROOT / "docs" / "man").glob("*")):
        if path.suffix not in (".1", ".5", ".8"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        header = re.search(r'^\.TH\s+.*?"sessd\s+([^"]+)"', text, re.M)
        if header is None:
            report.fail(tag, f"no 'sessd VERSION' in .TH of {path.name}")
        else:
            man_versions[path.name] = header.group(1)

    if not man_versions:
        report.fail(tag, "no man page version headers found")
    elif set(man_versions.values()) == {expected}:
        report.ok(
            tag, f"{len(man_versions)} man .TH headers == meson.build version {expected}"
        )
    else:
        report.fail(
            tag,
            "man .TH version headers differ from meson.build",
            [f"{name}={value}" for name, value in sorted(man_versions.items())],
        )

    status_versions = {}
    for rel in ("README.md", "docs/README.md"):
        text = read(rel)
        if text is None:
            report.fail(tag, "missing " + rel)
            continue
        status = re.search(r"\*\*Status:\*\*\s*(\d+(?:\.\d+)*)", text)
        if status is None:
            report.fail(tag, "no **Status:** line in " + rel)
        else:
            status_versions[rel] = status.group(1)

    if len(status_versions) == 2 and set(status_versions.values()) == {expected}:
        report.ok(tag, f"README Status lines == meson.build version {expected}")
    else:
        report.fail(
            tag,
            "README Status line differs from meson.build",
            [f"{name}={value}" for name, value in sorted(status_versions.items())],
        )


def main():
    report = Report()
    doc_methods = None
    for check in (test_t1_config, test_t2_reload, test_t3_cli, test_t4_methods):
        try:
            result = check(report)
            if check is test_t4_methods:
                doc_methods = result
        except Exception as error:  # keep the rest of the gate running
            report.fail(check.__name__, f"unexpected {type(error).__name__}: {error}")

    for check, args in (
        (test_t5_errors, (report, doc_methods)),
        (test_t6_api_version, (report,)),
        (test_t7_versions, (report,)),
    ):
        try:
            check(*args)
        except Exception as error:
            report.fail(check.__name__, f"unexpected {type(error).__name__}: {error}")

    return report.emit()


if __name__ == "__main__":
    sys.exit(main())
