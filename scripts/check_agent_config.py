#!/usr/bin/env python3
"""Check the files AI coding agents read in a repository.

Scans instruction files (CLAUDE.md, AGENTS.md, SKILL.md, .claude/, Cursor and
Copilot rules) and agent configuration (.mcp.json, .claude/settings*.json,
plugin manifests and hooks) for:

  hidden-characters    invisible or direction-changing Unicode in instructions
  secret               credential-looking values (the value is never printed)
  literal-credential   a token or key written into MCP env or headers
  broad-permissions    settings that let an agent run anything unprompted
  hook                 commands that run automatically, flagged for review
  unpinned-launcher    an MCP server started with whatever version is newest
  insecure-server      an MCP server reached over plain http
  unchecked            a file that could not be read or parsed

It reads files only: nothing is executed and nothing is sent anywhere. Findings
are leads to confirm, and a clean result covers only the files listed.

Exit codes: 0 no finding at or above --fail-on; 1 at least one; 2 usage error.
"""

import argparse
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

import secret_patterns

SEVERITIES = ("info", "low", "medium", "high", "critical")
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
MAX_BYTES = 2 * 1024 * 1024

INSTRUCTION_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", "SKILL.md",
                     ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
CONFIG_NAMES = {".mcp.json", "mcp.json", "settings.json", "settings.local.json",
                "plugin.json", "marketplace.json", "hooks.json"}
CONFIG_PARENTS = {".claude", ".claude-plugin", ".cursor", ".vscode", "hooks"}

# Invisible or direction-changing characters. ZWJ and ZWNJ are legitimate
# inside emoji and some scripts, so they count only between ASCII characters.
ALWAYS_HIDDEN = (
    {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF, 0x200E, 0x200F}
    | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | set(range(0xE0000, 0xE0080))
)
JOINERS = {0x200C, 0x200D}

CREDENTIAL_KEY = re.compile(r"token|secret|password|passwd|credential|authorization|api[-_]?key|^auth$", re.I)
PINNED_NPM = re.compile(r"^(?:@[^/@\s]+/)?[^@\s]+@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
PINNED_PY = re.compile(r"^[A-Za-z0-9._-]+(?:\[[^\]]+\])?(?:==|@)\d+(?:\.\d+)+\S*$")
RISKY_HOOK = re.compile(
    r"https?://|(?:curl|wget)\b[^|;&]*\|\s*(?:ba|z)?sh\b|base64\s+(?:-d|--decode)|\beval\b|/dev/tcp/|\bnc\s+-", re.I)
ANY_SHELL = re.compile(r"^Bash(?:\((?:\*|:\*|\*:\*)\))?$")
RISKY_SHELL = re.compile(
    r"^Bash\((curl|wget|sh|bash|zsh|python3?|node|npx|sudo|rm|eval|ssh|scp|nc)(?::\*| \*|\*)?\)$")
LOCAL_HOST = re.compile(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", re.I)


class Findings:
    def __init__(self):
        self.items = []

    def add(self, severity, rule, path, message, line=None):
        self.items.append({"severity": severity, "rule": rule, "file": path,
                           "line": line, "message": message})


def is_agent_file(rel):
    """Return 'instructions', 'config' or None for a repository-relative path."""
    parts = rel.parts
    name = rel.name
    if name in INSTRUCTION_NAMES:
        return "instructions"
    if ".claude" in parts and name.endswith((".md", ".mdc")):
        return "instructions"
    if len(parts) >= 3 and parts[-3:-1] == (".cursor", "rules"):
        return "instructions"
    if len(parts) >= 3 and parts[-3:-1] == (".github", "instructions"):
        return "instructions"
    if name == ".mcp.json":
        return "config"
    if name in CONFIG_NAMES and len(parts) >= 2 and parts[-2] in CONFIG_PARENTS:
        return "config"
    return None


def discover(root):
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(current) / name
            rel = path.relative_to(root)
            kind = is_agent_file(rel)
            if kind:
                yield path, rel.as_posix(), kind


def check_hidden(text, rel, out):
    for number, line in enumerate(text.split("\n"), 1):
        found = []
        for index, char in enumerate(line):
            code = ord(char)
            if code == 0xFEFF and number == 1 and index == 0:
                continue  # a byte-order mark at the start of a file
            if code in ALWAYS_HIDDEN:
                found.append(code)
            elif code in JOINERS:
                before = line[index - 1] if index else " "
                after = line[index + 1] if index + 1 < len(line) else " "
                if before.isascii() and after.isascii():
                    found.append(code)
        if found:
            names = sorted({f"U+{c:04X} {unicodedata.name(chr(c), 'unnamed')}" for c in found})
            out.add("high", "hidden-characters", rel,
                    f"{len(found)} invisible character(s): {'; '.join(names)}", number)


def check_secrets(text, rel, out):
    for name, match in secret_patterns.find(text):
        line = text.count("\n", 0, match.start()) + 1
        out.add("critical", "secret", rel, f"value that looks like a {name}", line)


def check_permissions(data, rel, out):
    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            out.add("high", "broad-permissions", rel,
                    "defaultMode is bypassPermissions: every tool call runs without asking")
        allow = permissions.get("allow")
        for entry in allow if isinstance(allow, list) else []:
            if not isinstance(entry, str):
                continue
            if ANY_SHELL.match(entry):
                out.add("high", "broad-permissions", rel, f"allow rule {entry!r} permits any shell command")
            elif RISKY_SHELL.match(entry):
                out.add("medium", "broad-permissions", rel,
                        f"allow rule {entry!r} permits a command that can fetch or run arbitrary code")
    if data.get("enableAllProjectMcpServers") is True:
        out.add("medium", "broad-permissions", rel,
                "enableAllProjectMcpServers approves every MCP server the repository declares")


def hook_commands(hooks):
    """Yield (event, command) for each command hook in a 'hooks' setting."""
    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("command"), str):
                yield node["command"]
            for value in node.values():
                yield from walk(value)
        elif isinstance(node, list):
            for item in node:
                yield from walk(item)

    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for command in walk(groups):
                yield event, command
    else:
        for command in walk(hooks):
            yield None, command


def check_hooks(data, rel, out):
    hooks = data.get("hooks")
    if not isinstance(hooks, (dict, list)):
        return
    for event, command in hook_commands(hooks):
        shown = secret_patterns.redact(command)
        shown = shown if len(shown) <= 120 else shown[:117] + "..."
        if RISKY_HOOK.search(command):
            out.add("high", "hook", rel,
                    f"{event or 'hook'} runs a command that reaches the network or decodes and runs text: {shown}")
        else:
            out.add("medium", "hook", rel, f"{event or 'hook'} runs automatically; review: {shown}")


def launcher_package(command, args):
    """Return (kind, package) for a package launcher, or (None, None)."""
    base = os.path.basename(command)
    words = [a for a in args if isinstance(a, str)]
    if base in ("pnpm", "yarn") and words[:1] == ["dlx"]:
        base, words = "npx", words[1:]
    elif base == "npm" and words[:1] == ["exec"]:
        base, words = "npx", words[1:]
    elif base == "uv" and words[:2] == ["tool", "run"]:
        base, words = "uvx", words[2:]
    elif base == "pipx" and words[:1] == ["run"]:
        base, words = "uvx", words[1:]
    if base not in ("npx", "bunx", "uvx"):
        return None, None
    index = 0
    while index < len(words):
        word = words[index]
        if word in ("-p", "--package", "--from"):  # the next word is the package
            return base, words[index + 1] if index + 1 < len(words) else None
        if word in ("--python", "--with", "-c", "--call"):  # the next word is that flag's value
            index += 2
            continue
        if not word.startswith("-"):
            return base, word
        index += 1
    return base, None


def check_mcp_servers(data, rel, out):
    servers = {}
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            servers.update(data[key])
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        url = server.get("url")
        if isinstance(url, str) and url.lower().startswith("http://") and not LOCAL_HOST.match(url):
            out.add("high", "insecure-server", rel, f"MCP server {name!r} is reached over plain http")
        command, args = server.get("command"), server.get("args") or []
        if isinstance(command, str) and isinstance(args, list):
            kind, package = launcher_package(command, args)
            if kind:
                pinned = package and (PINNED_NPM if kind in ("npx", "bunx") else PINNED_PY).match(package)
                if not pinned:
                    out.add("high", "unpinned-launcher", rel,
                            f"MCP server {name!r} starts {package or 'a package'} with no exact version, "
                            "so each start runs whatever is newest")
            elif os.path.basename(command) == "docker" and "run" in args:
                if not any(isinstance(a, str) and "@sha256:" in a for a in args):
                    out.add("medium", "unpinned-launcher", rel,
                            f"MCP server {name!r} runs a container image that is not pinned by digest")
        for section in ("env", "headers"):
            values = server.get(section)
            for key, value in values.items() if isinstance(values, dict) else []:
                if (CREDENTIAL_KEY.search(str(key)) and isinstance(value, str) and len(value) >= 8
                        and "${" not in value and not value.startswith("$")):
                    out.add("critical", "literal-credential", rel,
                            f"MCP server {name!r} has a literal value for {section}.{key}; "
                            "use an environment reference instead")


def scan(root):
    """Return (findings, files checked) for the agent files under root."""
    out, checked = Findings(), []
    for path, rel, kind in discover(root):
        checked.append(rel)
        if path.is_symlink():
            out.add("medium", "unchecked", rel, "symbolic link was not followed")
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            out.add("high", "unchecked", rel, f"could not be read ({exc.strerror})")
            continue
        if len(raw) > MAX_BYTES:
            out.add("medium", "unchecked", rel, f"larger than {MAX_BYTES} bytes; not checked")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            out.add("high", "unchecked", rel, "is not valid UTF-8; not checked")
            continue
        check_hidden(text, rel, out)
        check_secrets(text, rel, out)
        if kind != "config":
            continue
        try:
            data = json.loads(text)
        except ValueError:
            out.add("high", "unchecked", rel, "is not valid JSON, so its settings could not be checked")
            continue
        if isinstance(data, dict):
            check_permissions(data, rel, out)
            check_hooks(data, rel, out)
            check_mcp_servers(data, rel, out)
    return out.items, checked


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", nargs="?", default=".", help="repository or folder to check")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high",
                        help="lowest severity that makes the exit code 1 (default: high)")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"error: {args.path} is not a folder", file=sys.stderr)
        return 2
    findings, checked = scan(root)
    findings.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["file"], f["line"] or 0))
    threshold = SEVERITIES.index(args.fail_on)
    failing = [f for f in findings if SEVERITIES.index(f["severity"]) >= threshold]

    if args.json:
        print(json.dumps({"files_checked": checked, "findings": findings}, indent=2))
    else:
        for f in findings:
            where = f["file"] + (f":{f['line']}" if f["line"] else "")
            print(f"[{f['severity'].upper()}] {f['rule']}  {where}  {f['message']}")
        counts = ", ".join(f"{sum(1 for f in findings if f['severity'] == s)} {s}"
                           for s in reversed(SEVERITIES) if any(f["severity"] == s for f in findings))
        print(f"{len(checked)} agent file(s) checked; {counts or 'no findings'}.")
        if not checked:
            print("No agent files were found, so nothing was checked.")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
