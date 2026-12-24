"""The tool registry: which tools are adopted, how they are pinned, what they may run.

`tools/registry.json` is the one place that names a tool's version, licence,
install method and profiles. The installer, the runner, the detector checks
and the tables in the guides all read it, so they cannot drift apart.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import jsonio
from .engagement import RISKS
from .errors import RegistryError

SCHEMA = 1
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "tools" / "registry.json"

STATUSES = ("adopted", "candidate", "retired")
RUNS_IN = ("session", "github-actions", "owner-vm")
METHODS = ("go-install", "git", "pip", "apt", "github-action", "bundled", "manual")
LAYERS = ("network", "application", "dns", "code")
TARGET_KINDS = {
    "network": ("ip", "cidr", "host"),
    "application": ("url", "host", "ip"),
    "dns": ("host",),
    "code": ("path",),
}
REQUEST_MODES = ("rate", "estimate", "none")

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}\Z")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
_COMMIT = re.compile(r"^[0-9a-f]{40}\Z")
_SEMVER = re.compile(r"^v\d+\.\d+\.\d+\Z")
_H1 = re.compile(r"^h1:[A-Za-z0-9+/]{43}=\Z")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"\{\{|\}\}|\{([^{}]*)\}|[{}]")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*\Z")
_FILES = re.compile(r"^\{files:([A-Za-z0-9_.*/-]+)\}\Z")
_FILES_ANYWHERE = re.compile(r"^\{files:\*\*/[A-Za-z0-9_.-]+\}\Z")

# What an argument template may contain. `bin:NAME` and `tool:NAME` point into
# the tools prefix and `files:PATTERN` becomes the matching files under a code
# target; the rest are filled in from the guard's decision. `repository` is a
# clean copy of the target's Git repository that the runner makes for the run,
# and `history_options` the `git log` options that list every commit in it.
PLACEHOLDERS = ("target", "base_url", "host", "port", "hostport", "address", "n", "path", "out", "home", "rate",
                "rate_count", "rate_seconds", "concurrency", "exclude_file", "targets_file",
                "resolvers_file", "seconds", "repository", "history_options", "blank")
PREFIXED = ("bin", "tool", "files")
# Variables a profile may not set: they would change what runs, or where it sends data.
FORBIDDEN_ENV = ("PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "HTTP_PROXY",
                 "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


@dataclass(frozen=True)
class Tool:
    id: str
    name: str
    purpose: str
    homepage: str
    licence: dict
    status: str
    runs_in: str
    install: dict
    network: str
    detector: str | None = None
    requires: tuple = ()
    system: tuple = ()                  # (command, package that provides it)
    added: str = ""
    reviewed: str = ""
    notes: str = ""

    @property
    def pin(self):
        """The pinned version as people write it, for tables and records."""
        install = self.install
        method = install["method"]
        if method == "go-install":
            return install["version"]
        if method in ("git", "github-action"):
            return f"{install['tag']} ({install['commit'][:12]})"
        if method == "pip":
            return install["version"]
        if method == "apt":
            return f"{install['minimum_version']} or newer (system package)"
        if method == "manual" and "commit" in install:
            return f"{install['tag']} ({install['commit'][:12]})"
        return ""


@dataclass(frozen=True)
class Profile:
    id: str
    tool: str
    title: str
    description: str
    risk: str
    layer: str
    target_kinds: tuple
    requests: dict
    timeout_seconds: int
    argv: tuple = ()
    builtin: str | None = None
    parser: str | None = None
    external_services: tuple = ()
    excludes: bool = False
    per_address: bool = False
    any_path: bool = False
    default_port: int | None = None
    coverage_domains: tuple = ()
    ok_exit_codes: tuple = (0,)
    nothing_exit_codes: tuple = ()      # the tool's way of saying it found nothing of the kind it checks
    env: dict = field(default_factory=dict)
    copy: dict = field(default_factory=dict)
    options: dict = field(default_factory=dict)
    own_settings: tuple = ()
    notes: str = ""


@dataclass(frozen=True)
class Registry:
    tools: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=dict)
    path: Path | None = None

    def tool(self, tool_id):
        try:
            return self.tools[tool_id]
        except KeyError:
            raise RegistryError(f"there is no tool called {tool_id!r}; see: asec tools list") from None

    def profile(self, profile_id):
        try:
            return self.profiles[profile_id]
        except KeyError:
            raise RegistryError(
                f"there is no profile called {profile_id!r}; see: asec profiles list") from None

    def status_of(self, profile):
        return self.tools[profile.tool].status

    def install_order(self, tool_ids=None):
        """The tools to install, each after the tools it requires."""
        wanted = list(tool_ids) if tool_ids else [
            tool.id for tool in self.tools.values()
            if tool.status == "adopted" and tool.runs_in == "session"]
        ordered, seen = [], set()

        def visit(tool_id, trail):
            if tool_id in trail:
                raise RegistryError(f"the tools {' -> '.join((*trail, tool_id))} require each other")
            if tool_id in seen:
                return
            tool = self.tool(tool_id)
            for needed in tool.requires:
                visit(needed, (*trail, tool_id))
            seen.add(tool_id)
            ordered.append(tool)

        for tool_id in wanted:
            visit(tool_id, ())
        return ordered


def _problems_for_install(where, install, problems):
    if not isinstance(install, dict) or install.get("method") not in METHODS:
        problems.append(f"{where}.method must be one of {', '.join(METHODS)}")
        return
    method = install["method"]

    def need(key, pattern=None, what="text"):
        value = install.get(key)
        if not isinstance(value, str) or not value or (pattern and not pattern.match(value)):
            problems.append(f"{where}.{key} must be {what}")

    if method == "go-install":
        need("module")
        need("package")
        need("version", _SEMVER, "an exact version such as v1.2.3")
        need("h1", _H1, "the module's h1: hash from the Go checksum database")
        need("binary")
    elif method == "git":
        need("url")
        need("tag")
        need("commit", _COMMIT, "a full 40-character commit ID")
        need("directory")
        if not str(install.get("url", "")).startswith("https://"):
            problems.append(f"{where}.url must start with https://")
    elif method == "pip":
        need("package")
        need("version")
        need("requirements")
        need("binary")
    elif method == "apt":
        need("package")
        need("minimum_version")
        need("binary")
    elif method == "github-action":
        need("repository")
        need("tag")
        need("commit", _COMMIT, "a full 40-character commit ID")
        image = install.get("image")
        if image is not None and (not isinstance(image, dict) or not image.get("name")
                                  or not _DIGEST.match(str(image.get("digest", "")))):
            problems.append(f"{where}.image must have a name and a sha256: digest")
    elif method == "manual":
        need("instructions")
        if "commit" in install:
            need("repository")
            need("tag")
            need("commit", _COMMIT, "a full 40-character commit ID")
    known = {
        "go-install": {"module", "package", "version", "h1", "binary"},
        "git": {"url", "tag", "commit", "directory", "links"},
        "pip": {"package", "version", "requirements", "binary"},
        "apt": {"package", "minimum_version", "binary"},
        "github-action": {"repository", "tag", "commit", "image"},
        "manual": {"instructions", "repository", "tag", "commit"},
        "bundled": set(),
    }[method] | {"method"}
    for key in install:
        if key not in known:
            problems.append(f"{where} has an unknown key {key!r}")
    links = install.get("links", {})
    if not isinstance(links, dict) or any(
            not re.fullmatch(r"[A-Za-z0-9._-]+", str(name)) or not isinstance(path, str)
            or path.startswith("/") or ".." in path.split("/") for name, path in links.items()):
        problems.append(f"{where}.links must map a command name to a path inside the directory")
    for key in ("binary", "directory"):
        if key in install and not re.fullmatch(r"[A-Za-z0-9._-]+", str(install[key])):
            problems.append(f"{where}.{key} must be a plain name")


def _positive(value):
    return not isinstance(value, bool) and isinstance(value, (int, float)) and 0 < value < float("inf")


def placeholders(text):
    """The placeholder names in a template. Raises RegistryError on a stray brace."""
    names = []
    for match in _TOKEN.finditer(text):
        if match.group(0) in ("{{", "}}"):
            continue
        if match.group(1) is None:
            raise RegistryError(f"{text!r} has a stray brace; write {{{{ or }}}} for a literal one")
        names.append(match.group(1))
    return names


def render(text, values):
    """Fill a template in. `values` maps a placeholder name, prefix included, to its text."""
    def replace(match):
        token = match.group(0)
        if token == "{{":
            return "{"
        if token == "}}":
            return "}"
        if match.group(1) is None:
            raise RegistryError(f"{text!r} has a stray brace")
        try:
            return str(values[match.group(1)])
        except KeyError:
            raise RegistryError(f"nothing is known for {{{match.group(1)}}} in {text!r}") from None
    return _TOKEN.sub(replace, text)


def _template_problems(where, text):
    try:
        names = placeholders(text)
    except RegistryError as error:
        return [f"{where}: {error}"]
    found = []
    for name in names:
        base, _, argument = name.partition(":")
        if base in PREFIXED:
            if not re.fullmatch(r"[A-Za-z0-9_.*/-]+", argument):
                found.append(f"{where}: {{{base}:...}} needs a plain name")
        elif argument or base not in PLACEHOLDERS:
            found.append(f"{where} uses the unknown placeholder {{{name}}}")
    return found


def problems_in(raw):
    """Every structural problem in the parsed registry. The intake rules are in gate.py."""
    problems = []
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA:
        return [f"schema must be {SCHEMA}"]
    tools, profiles = raw.get("tools"), raw.get("profiles")
    if not isinstance(tools, list) or not isinstance(profiles, list):
        return ["tools and profiles must both be lists"]

    tool_ids = set()
    for index, tool in enumerate(tools):
        where = f"tools[{index}]"
        if not isinstance(tool, dict) or not isinstance(tool.get("id"), str) or not _ID.match(tool["id"]):
            problems.append(f"{where}.id must be lower-case letters, digits and hyphens")
            continue
        where = f"tool {tool['id']}"
        if tool["id"] in tool_ids:
            problems.append(f"{where} is listed twice")
        tool_ids.add(tool["id"])
        allowed = {"id", "name", "purpose", "homepage", "licence", "status", "runs_in", "install",
                   "network", "detector", "requires", "system", "added", "reviewed", "notes"}
        for key in tool:
            if key not in allowed:
                problems.append(f"{where} has an unknown key {key!r}")
        for key in ("name", "purpose", "homepage", "network", "added"):
            if not isinstance(tool.get(key), str) or not tool.get(key):
                problems.append(f"{where}.{key} must be filled in")
        if not str(tool.get("homepage", "")).startswith("https://"):
            problems.append(f"{where}.homepage must start with https://")
        if tool.get("status") not in STATUSES:
            problems.append(f"{where}.status must be one of {', '.join(STATUSES)}")
        if tool.get("runs_in") not in RUNS_IN:
            problems.append(f"{where}.runs_in must be one of {', '.join(RUNS_IN)}")
        licence = tool.get("licence")
        if not isinstance(licence, dict) or set(licence) - {"spdx", "evidence", "checked", "notes"}:
            problems.append(f"{where}.licence must hold spdx, evidence, checked and optional notes")
        system = tool.get("system", [])
        if not isinstance(system, list) or any(
                not isinstance(item, dict) or set(item) != {"command", "package"}
                or not all(isinstance(value, str) and value for value in item.values()) for item in system):
            problems.append(f"{where}.system must list a command and the package that provides it")
        if not _DATE.match(str(tool.get("added", ""))):
            problems.append(f"{where}.added must be a date")
        _problems_for_install(f"{where}.install", tool.get("install"), problems)
        if not isinstance(tool.get("requires", []), list):
            problems.append(f"{where}.requires must be a list")
    for tool in tools:
        if isinstance(tool, dict):
            for needed in tool.get("requires", []) if isinstance(tool.get("requires", []), list) else []:
                if needed not in tool_ids:
                    problems.append(f"tool {tool.get('id')} requires the unknown tool {needed!r}")

    profile_ids = set()
    for index, profile in enumerate(profiles):
        where = f"profiles[{index}]"
        if not isinstance(profile, dict) or not isinstance(profile.get("id"), str) \
                or not _ID.match(profile["id"]):
            problems.append(f"{where}.id must be lower-case letters, digits and hyphens")
            continue
        where = f"profile {profile['id']}"
        if profile["id"] in profile_ids:
            problems.append(f"{where} is listed twice")
        profile_ids.add(profile["id"])
        allowed = {"id", "tool", "title", "description", "risk", "layer", "target_kinds", "requests",
                   "timeout_seconds", "argv", "builtin", "parser", "external_services", "excludes",
                   "per_address", "any_path", "default_port", "coverage_domains", "ok_exit_codes",
                   "nothing_exit_codes", "env", "copy", "options", "own_settings", "notes"}
        for key in profile:
            if key not in allowed:
                problems.append(f"{where} has an unknown key {key!r}")
        if profile.get("tool") not in tool_ids:
            problems.append(f"{where} names the unknown tool {profile.get('tool')!r}")
        for key in ("title", "description"):
            if not isinstance(profile.get(key), str) or not profile.get(key):
                problems.append(f"{where}.{key} must be filled in")
        if profile.get("risk") not in RISKS:
            problems.append(f"{where}.risk must be one of {', '.join(RISKS)}")
        layer = profile.get("layer")
        if layer not in LAYERS:
            problems.append(f"{where}.layer must be one of {', '.join(LAYERS)}")
            continue
        kinds = profile.get("target_kinds")
        if not isinstance(kinds, list) or not kinds or any(kind not in TARGET_KINDS[layer] for kind in kinds):
            problems.append(f"{where}.target_kinds must be chosen from {', '.join(TARGET_KINDS[layer])}")
        requests = profile.get("requests")
        if not isinstance(requests, dict) or requests.get("mode") not in REQUEST_MODES:
            problems.append(f"{where}.requests.mode must be one of {', '.join(REQUEST_MODES)}")
        else:
            mode = requests["mode"]
            for key in requests:
                if key not in ("mode", "default_rate", "estimate", "peak_rate", "per_host", "counts",
                               "measured"):
                    problems.append(f"{where}.requests has an unknown key {key!r}")
            if mode == "rate" and not _positive(requests.get("default_rate")):
                problems.append(f"{where}.requests.default_rate must be a positive number")
            if mode != "rate" and "default_rate" in requests:
                problems.append(f"{where}.requests.default_rate belongs to mode 'rate' only")
            if mode == "estimate" or "estimate" in requests:
                estimate = requests.get("estimate")
                if isinstance(estimate, bool) or not isinstance(estimate, int) or estimate <= 0 \
                        or mode == "none":
                    problems.append(f"{where}.requests.estimate must be a positive whole number")
            if "peak_rate" in requests and (mode != "estimate" or not _positive(requests["peak_rate"])):
                problems.append(f"{where}.requests.peak_rate must be a positive number, in mode 'estimate'")
            if mode == "estimate" and layer in ("network", "application") and "peak_rate" not in requests:
                problems.append(f"{where}: a profile that cannot be slowed must state its peak_rate")
            per_host = requests.get("per_host")
            if "per_host" in requests and (mode != "rate" or layer != "network" or isinstance(per_host, bool)
                                           or not isinstance(per_host, int) or per_host <= 0):
                problems.append(f"{where}.requests.per_host must be a positive whole number, on a network "
                                "profile in mode 'rate'")
            if "counts" in requests and (requests["counts"] is not True or mode != "rate"
                                         or profile.get("builtin") is None):
                problems.append(f"{where}.requests.counts is for a built-in check in mode 'rate' that counts "
                                "its own requests")
        timeout = profile.get("timeout_seconds")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 86_400:
            problems.append(f"{where}.timeout_seconds must be from 1 to 86400")
        argv, builtin = profile.get("argv"), profile.get("builtin")
        if (argv is None) == (builtin is None):
            problems.append(f"{where} must have either argv or builtin")
        if argv is not None:
            if not isinstance(argv, list) or not argv or any(not isinstance(a, str) or not a for a in argv):
                problems.append(f"{where}.argv must be a list of non-empty strings")
            else:
                for argument in argv:
                    problems.extend(_template_problems(f"{where}.argv", argument))
                    if "{files:" in argument and (layer != "code" or not _FILES.match(argument)):
                        problems.append(f"{where}.argv: {{files:PATTERN}} must be a whole argument of a "
                                        "code profile, with a plain pattern")
                    elif "{files:" in argument and "**" in argument and not _FILES_ANYWHERE.match(argument):
                        problems.append(f"{where}.argv: in {{files:PATTERN}}, ** may only come first, as "
                                        "**/NAME, for the files of that name at any depth")
                    if "{repository}" in argument and (layer != "code" or argument != "{repository}"):
                        problems.append(f"{where}.argv: {{repository}} must be a whole argument of a "
                                        "code profile")
                    if "{history_options}" in argument and "{repository}" not in argv:
                        problems.append(f"{where}.argv: {{history_options}} describes the clean copy, so it "
                                        "needs {repository} as well")
                if any("{history_options}" in argument for argument in argv) and any(
                        "{out}" in argument and "{n}" not in argument for argument in argv):
                    problems.append(f"{where}.argv: a profile that takes {{history_options}} is run once for "
                                    "each pass over the history, so a file it writes under {out} needs {n} "
                                    "in its name")
                if not isinstance(argv[0], str) or not re.fullmatch(r"\{bin:[A-Za-z0-9._-]+\}", argv[0]):
                    problems.append(f"{where}.argv must start with a {{bin:NAME}} from the tools prefix")
        for key in ("env", "copy"):
            table = profile.get(key, {})
            if not isinstance(table, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                                  for k, v in table.items()):
                problems.append(f"{where}.{key} must map text to text")
                continue
            for name, value in table.items():
                problems.extend(_template_problems(f"{where}.{key}", value))
                if key == "env" and (not _ENV_NAME.match(name) or name in FORBIDDEN_ENV
                                     or name.startswith(("LD_", "DYLD_"))):
                    problems.append(f"{where}.env may not set {name}")
                if key == "copy":
                    problems.extend(_template_problems(f"{where}.copy", name))
                    if not name.startswith(("{home}/", "{out}/")) or ".." in name:
                        problems.append(f"{where}.copy may only write under {{home}} or {{out}}")
        if layer in ("network", "application") and isinstance(requests, dict) \
                and requests.get("mode") == "none":
            problems.append(f"{where}: a profile that contacts a target must declare its requests")
        if profile.get("any_path") and (layer != "application" or "url" in (kinds or [])):
            problems.append(f"{where}: any_path is for application profiles that take hosts, not URLs")
        own = profile.get("own_settings", [])
        if not isinstance(own, list) or (layer != "code" and own) or any(
                not isinstance(item, str) or not re.fullmatch(r"(\*\*/)?[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*", item)
                or ".." in item.split("/") for item in own):
            problems.append(f"{where}.own_settings must list plain paths, or **/name, in a code profile")
        for key in ("excludes", "per_address", "any_path"):
            if not isinstance(profile.get(key, False), bool):
                problems.append(f"{where}.{key} must be true or false")
        port = profile.get("default_port")
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
            problems.append(f"{where}.default_port must be a port number")
        codes = profile.get("ok_exit_codes", [0])
        if not isinstance(codes, list) or not codes or any(
                isinstance(code, bool) or not isinstance(code, int) for code in codes):
            problems.append(f"{where}.ok_exit_codes must be a list of whole numbers")
        nothing = profile.get("nothing_exit_codes", [])
        if not isinstance(nothing, list) or any(
                isinstance(code, bool) or not isinstance(code, int) or not 1 <= code <= 255 for code in nothing) \
                or (isinstance(codes, list) and set(nothing) & set(codes)) or (nothing and not argv):
            problems.append(f"{where}.nothing_exit_codes must list exit codes from 1 to 255 of a command, "
                            "none of which is in ok_exit_codes")
        for key in ("external_services", "coverage_domains"):
            if not isinstance(profile.get(key, []), list) or any(
                    not isinstance(item, str) or not item for item in profile.get(key, [])):
                problems.append(f"{where}.{key} must be a list of text")
    return problems


def _tool(raw):
    return Tool(
        id=raw["id"], name=raw["name"], purpose=raw["purpose"], homepage=raw["homepage"],
        licence=raw["licence"], status=raw["status"], runs_in=raw["runs_in"], install=raw["install"],
        network=raw["network"], detector=raw.get("detector"), requires=tuple(raw.get("requires", ())),
        system=tuple((item["command"], item["package"]) for item in raw.get("system", ())),
        added=raw.get("added", ""), reviewed=raw.get("reviewed", ""), notes=raw.get("notes", ""))


def _profile(raw):
    return Profile(
        id=raw["id"], tool=raw["tool"], title=raw["title"], description=raw["description"],
        risk=raw["risk"], layer=raw["layer"], target_kinds=tuple(raw["target_kinds"]),
        requests=raw["requests"], timeout_seconds=raw["timeout_seconds"],
        argv=tuple(raw.get("argv") or ()), builtin=raw.get("builtin"), parser=raw.get("parser"),
        external_services=tuple(raw.get("external_services", ())), excludes=bool(raw.get("excludes", False)),
        per_address=bool(raw.get("per_address", False)), any_path=bool(raw.get("any_path", False)),
        default_port=raw.get("default_port"), coverage_domains=tuple(raw.get("coverage_domains", ())),
        ok_exit_codes=tuple(raw.get("ok_exit_codes", (0,))),
        nothing_exit_codes=tuple(raw.get("nothing_exit_codes", ())), env=dict(raw.get("env", {})),
        copy=dict(raw.get("copy", {})), options=dict(raw.get("options", {})),
        own_settings=tuple(raw.get("own_settings", ())), notes=raw.get("notes", ""))


def parse(raw, path=None):
    """Check a parsed registry and build it. Raises RegistryError listing what is wrong."""
    problems = problems_in(raw)
    if not problems:
        from . import gate                      # imported here: the gate reads this module's helpers
        problems = gate.problems(raw)
    if problems:
        raise RegistryError((f"{path}: " if path else "") + "; ".join(problems))
    return Registry(
        tools={item["id"]: _tool(item) for item in raw["tools"]},
        profiles={item["id"]: _profile(item) for item in raw["profiles"]},
        path=path)


def load(path=None):
    """Read and check the registry file. Raises RegistryError listing what is wrong."""
    path = Path(path) if path else DEFAULT_PATH
    return parse(jsonio.read_json(path), path)
