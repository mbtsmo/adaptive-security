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

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_SEMVER = re.compile(r"^v\d+\.\d+\.\d+$")
_H1 = re.compile(r"^h1:[A-Za-z0-9+/]{43}=$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_PLACEHOLDER = re.compile(r"\{([a-z_]+(?::[a-z0-9._-]+)?)\}")

# What an argument template may contain. `bin:NAME` and `tool:NAME` point into
# the tools prefix; the rest are filled in from the guard's decision.
PLACEHOLDERS = ("target", "host", "port", "hostport", "address", "url", "path", "out", "rate",
                "concurrency", "exclude_file", "targets_file", "seconds")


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
            return f"{install['package']} >= {install['minimum_version']} (system package)"
        return install.get("version", "")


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
    default_port: int | None = None
    coverage_domains: tuple = ()
    ok_exit_codes: tuple = (0,)
    outputs: tuple = ()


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
            need("commit", _COMMIT, "a full 40-character commit ID")


def problems_in(raw):
    """Every structural problem in the parsed registry. Policy lives in the tests."""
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
                   "network", "detector", "requires", "added", "reviewed", "notes"}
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
        if not isinstance(tool.get("licence"), dict):
            problems.append(f"{where}.licence must be an object")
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
                   "per_address", "default_port", "coverage_domains", "ok_exit_codes", "outputs"}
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
        elif requests["mode"] == "rate" and not (
                isinstance(requests.get("default_rate"), (int, float)) and requests["default_rate"] > 0):
            problems.append(f"{where}.requests.default_rate must be a positive number")
        elif requests["mode"] == "estimate" and not (
                isinstance(requests.get("estimate"), int) and requests["estimate"] > 0):
            problems.append(f"{where}.requests.estimate must be a positive whole number")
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
                    for name in _PLACEHOLDER.findall(argument):
                        base = name.split(":")[0]
                        if base not in PLACEHOLDERS and base not in ("bin", "tool"):
                            problems.append(f"{where}.argv uses the unknown placeholder {{{name}}}")
                first = argv[0]
                if not (first.startswith("{bin:") or first.startswith("{tool:")):
                    problems.append(f"{where}.argv must start with a {{bin:NAME}} from the tools prefix")
        if layer in ("network", "application") and isinstance(requests, dict) \
                and requests.get("mode") == "none":
            problems.append(f"{where}: a profile that contacts a target must declare its requests")
    return problems


def _tool(raw):
    return Tool(
        id=raw["id"], name=raw["name"], purpose=raw["purpose"], homepage=raw["homepage"],
        licence=raw["licence"], status=raw["status"], runs_in=raw["runs_in"], install=raw["install"],
        network=raw["network"], detector=raw.get("detector"), requires=tuple(raw.get("requires", ())),
        added=raw.get("added", ""), reviewed=raw.get("reviewed", ""), notes=raw.get("notes", ""))


def _profile(raw):
    return Profile(
        id=raw["id"], tool=raw["tool"], title=raw["title"], description=raw["description"],
        risk=raw["risk"], layer=raw["layer"], target_kinds=tuple(raw["target_kinds"]),
        requests=raw["requests"], timeout_seconds=raw["timeout_seconds"],
        argv=tuple(raw.get("argv") or ()), builtin=raw.get("builtin"), parser=raw.get("parser"),
        external_services=tuple(raw.get("external_services", ())), excludes=bool(raw.get("excludes", False)),
        per_address=bool(raw.get("per_address", False)), default_port=raw.get("default_port"),
        coverage_domains=tuple(raw.get("coverage_domains", ())),
        ok_exit_codes=tuple(raw.get("ok_exit_codes", (0,))), outputs=tuple(raw.get("outputs", ())))


def load(path=None):
    """Read and check the registry. Raises RegistryError listing what is wrong."""
    path = Path(path) if path else DEFAULT_PATH
    raw = jsonio.read_json(path)
    problems = problems_in(raw)
    if problems:
        raise RegistryError(f"{path}: " + "; ".join(problems))
    return Registry(
        tools={item["id"]: _tool(item) for item in raw["tools"]},
        profiles={item["id"]: _profile(item) for item in raw["profiles"]},
        path=path)
