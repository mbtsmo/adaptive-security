"""The intake gate: what a tool and its profiles must meet before anything here runs them.

The registry will not load unless every rule below holds, so a tool cannot be
adopted, and a profile cannot be changed, without meeting them.

For an adopted tool:
  * a licence that someone read, with where they read it and when;
  * a pin that cannot move: a module hash, a commit ID or release hashes;
  * a statement of what it connects to;
  * for a tool that runs here, a detector check that proves it still works.

For a profile:
  * the target, the rate and the exclusions reach the tool only through the
    values the scope guard checked;
  * no option that hides a scan, forges where it comes from, sends it through
    someone else's machine, feeds in targets of its own, or tests whether a
    service can be knocked over;
  * the options each tool needs to stay inside what the profile promises.
"""

import ipaddress
import re

from . import registry as registry_module

_VERSION = re.compile(r"^v?\d+\.\d+(\.\d+)?\Z")
_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.+!_-]+)\Z")
_TARGET_PLACEHOLDERS = {
    "network": ("targets_file",),
    "application": ("target", "base_url", "address", "hostport"),
    "dns": ("host", "target"),
    "code": ("path", "repository"),
}

# Never, for any profile. Exact arguments, and arguments that begin with one of the prefixes.
DENIED = {
    "nmap": {
        "exact": {"-f", "-ff", "-sI", "-sN", "-sF", "-sX", "-b", "-T5", "-iR", "-A", "--badsum"},
        "prefix": ("--mtu", "-D", "-S", "-g", "--source-port", "--spoof-mac", "--data", "--proxies", "--proxy",
                   "--ip-options", "--scanflags", "--min-rate", "--defeat-", "--script-args", "-iR"),
        "why": "it hides or forges the scan, sends it through another machine, removes the rate limit, "
               "or picks targets of its own",
    },
    "ssh-audit": {
        "exact": {"--dheat", "--conn-rate-test", "-T", "--targets", "--socks5", "-g", "--gex-test"},
        "prefix": ("--dheat", "--conn-rate-test", "--targets", "--socks5", "--gex-test"),
        "why": "it is a denial-of-service test, a proxy, or a target list of its own",
    },
    "nuclei": {
        "exact": {"-l", "-list", "-resume", "-proxy", "-p", "-headless", "-code", "-dast", "-fuzz",
                  "-iserver", "-interactsh-server", "-cloud-upload", "-pd", "-dashboard", "-uc", "-uncover",
                  "-ut", "-update-templates", "-up", "-update", "-lfa", "-allow-local-file-access",
                  "-tu", "-template-url", "-w", "-workflows", "-wu", "-workflow-url", "-ai"},
        "prefix": (),
        "why": "it takes targets or templates from elsewhere, uses a proxy or an outside service, "
               "runs code, or fuzzes",
    },
    "testssl": {
        "exact": {"--phone-out", "--file", "-iL", "--mx", "--proxy", "--bugs", "--ssl-native"},
        "prefix": ("--proxy", "--file", "--mx"),
        "why": "it contacts outside services, uses a proxy, or takes targets of its own",
    },
    "osv-scanner": {"exact": {"--experimental-call-analysis", "--call-analysis", "fix", "--licenses",
                              "--experimental-licenses"},
                    "prefix": ("--call-analysis", "--licenses", "--experimental-licenses"),
                    "why": "it builds and runs the code it scans, rewrites its files, or asks a second service"},
    "gitleaks": {"exact": {"--follow-symlinks", "-c", "--config", "-b", "--baseline-path", "-i",
                           "--gitleaks-ignore-path"},
                 "prefix": ("--follow-symlinks", "--config", "--baseline-path", "--gitleaks-ignore-path"),
                 "why": "it reads through links that lead out of the directory in scope, or takes rules and "
                        "exceptions from a file"},
    "zizmor": {"exact": {"--fix", "--gh-token", "--gh-hostname"},
               "prefix": ("--fix", "--gh-token", "--gh-hostname"),
               "why": "it rewrites the files it audits, or signs in to GitHub"},
}

# Always, for every profile of the tool: (argument, the text that must follow it or None, reason).
REQUIRED = {
    "nmap": (("-n", None, "name lookups must stay off"),
             ("--max-rate", "{rate}", "the approved rate must be passed"),
             ("-iL", "{targets_file}", "targets must come from the scope guard"),
             ("--excludefile", "{exclude_file}", "exclusions must be passed"),
             ("--noninteractive", None, "it must not wait for a keyboard")),
    "ssh-audit": (("--skip-rate-test", None, "the connection-rate test must stay off"),),
    "nuclei": (("-ni", None, "out-of-band callbacks must stay off"),
               ("-duc", None, "update checks must stay off"),
               ("-dut", None, "template updates must stay off"),
               ("-fhr", None, "redirects must stay on the target host"),
               ("-or", None, "responses must not be copied into the report"),
               ("-r", "{resolvers_file}", "names must be looked up through the pinned resolver"),
               ("-rl", "{rate_count}", "the approved rate must be passed"),
               ("-rld", "{rate_seconds}s", "the approved rate must be passed"),
               ("-c", "{concurrency}", "the approved concurrency must be passed"),
               ("-t", None, "templates must come from the pinned checkout")),
    "testssl": (("--ip", "{address}", "the tool must connect to the address the guard checked"),),
    "gitleaks": (("--redact", None, "secrets must never reach the report"),
                 ("--ignore-gitleaks-allow", None, "a comment in the scanned files must not hide a secret")),
    "osv-scanner": (("--config", "{blank}", "the scanned project's own settings must not hide a package or "
                                            "a vulnerability"),
                    ("--x-no-default-plugins", None, "only the readers a profile names may run"),
                    ("--no-ignore", None, "a .gitignore in the scanned project must not hide a lockfile"),
                    ("--no-resolve", None, "package registries must not be contacted"),
                    ("--no-call-analysis=all", None, "the scanned project must not be built or analysed with "
                                                     "its own toolchain, and uncalled findings must not be hidden")),
    "zizmor": (("--no-config", None, "the scanned project's own settings must not switch an audit off"),
               ("--no-ignores", None, "a comment in the scanned files must not hide a finding")),
    "actionlint": (("-config-file", "{blank}", "the scanned project's own settings must not hide a finding"),
                   ("-shellcheck=", None, "no other program may be run on the scripts in a workflow"),
                   ("-pyflakes=", None, "no other program may be run on the scripts in a workflow")),
}
# What OSV-Scanner may read: lockfiles and bills of materials. Its other readers send more than package
# names to api.osv.dev: one describes C and C++ files by path and hash, one looks up the commits of
# repositories it finds.
OSV_PLUGINS = ("lockfile", "sbom")
_OSV_PLUGIN_OPTIONS = ("--x-plugins", "--experimental-plugins", "--x-disable-plugins",
                       "--experimental-disable-plugins", "--experimental-no-default-plugins")
# Gitleaks takes its rules from here before it looks for a .gitleaks.toml in what it scans.
GITLEAKS_ENVIRONMENT = {"GITLEAKS_CONFIG_TOML": "[extend]\nuseDefault = true\n"}
NUCLEI_EXCLUDED_TAGS = ("dos", "fuzz", "intrusive", "bruteforce")
NUCLEI_ENVIRONMENT = {"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true", "NUCLEI_TEMPLATES_DIR": None}
NMAP_SCRIPT_BANNED = ("dos", "brute", "exploit", "intrusive", "malware", "fuzzer", "vuln", "broadcast", "auth")


def _requirements_problems(where, install):
    path = registry_module.ROOT / install["requirements"]
    if not path.is_file():
        return [f"{where}: {install['requirements']} does not exist"]
    lines, current = [], ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#")[0].rstrip() if raw.lstrip().startswith("#") else raw.rstrip()
        if not line.strip():
            continue
        current += " " + line.rstrip("\\").strip()
        if not line.endswith("\\"):
            lines.append(current.strip())
            current = ""
    if current.strip():
        lines.append(current.strip())
    problems, pinned = [], {}
    for line in lines:
        parts = line.split()
        match = _REQUIREMENT.match(parts[0])
        if not match:
            problems.append(f"{where}: {install['requirements']}: {parts[0]!r} is not pinned with ==")
            continue
        hashes = [part for part in parts[1:] if re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", part)]
        if not hashes or len(hashes) != len(parts) - 1:
            problems.append(f"{where}: {install['requirements']}: {parts[0]} needs a sha256 hash for every file")
        pinned[match.group(1).lower().replace("_", "-")] = match.group(2)
    if pinned.get(install["package"].lower().replace("_", "-")) != install["version"]:
        problems.append(f"{where}: {install['requirements']} does not pin {install['package']} at "
                        f"{install['version']}")
    return problems


def _tool_problems(tool, covered):
    where = f"tool {tool['id']}"
    install = tool["install"]
    method = install["method"]
    problems = []
    licence = tool["licence"]
    if not isinstance(licence.get("spdx"), str) or not licence.get("spdx"):
        problems.append(f"{where}: an adopted tool needs a licence that someone has read (licence.spdx)")
    if not isinstance(licence.get("evidence"), str) or len(licence.get("evidence", "")) < 10:
        problems.append(f"{where}: say where the licence was read (licence.evidence)")
    for label, value in (("licence.checked", licence.get("checked")), ("reviewed", tool.get("reviewed"))):
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            problems.append(f"{where}: {label} must be the date it was done")
    if len(tool.get("network", "")) < 20:
        problems.append(f"{where}: say what the tool connects to (network)")
    if tool["runs_in"] == "session" and not tool.get("detector") and tool["id"] not in covered:
        problems.append(f"{where}: a tool that runs here needs a detector check, or must be required by "
                        "a tool that has one")
    if method == "go-install":
        if not _VERSION.match(install["version"]) or not install["h1"].startswith("h1:"):
            problems.append(f"{where}: pin an exact version and its module hash")
    elif method in ("git", "github-action") or (method == "manual" and "commit" in install):
        if not re.fullmatch(r"[0-9a-f]{40}", install.get("commit", "")):
            problems.append(f"{where}: pin a full commit ID")
        image = install.get("image")
        if image is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", str(image.get("digest", ""))):
            problems.append(f"{where}: pin the container image by digest")
    elif method == "pip":
        problems += _requirements_problems(where, install)
    elif method == "manual":
        problems.append(f"{where}: an adopted tool needs a pinned commit")
    return problems


_HOSTNAME = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(:\d+)?\Z")


def _names_a_place(argument):
    """Whether fixed text in a command line is an address, a network, a host name or a URL."""
    for part in {argument, argument.partition("=")[2]}:
        if not part:
            continue
        if "://" in part or _HOSTNAME.match(part):
            return True
        try:
            ipaddress.ip_network(part.strip("[]"), strict=False)
            return True
        except ValueError:
            pass
        host, _, port = part.rpartition(":")
        if host and port.isdigit():
            try:
                ipaddress.ip_address(host.strip("[]"))
                return True
            except ValueError:
                pass
    return False


def _follows(argv, flag, wanted):
    return any(argument == flag and (wanted is None or (index + 1 < len(argv) and argv[index + 1] == wanted))
               for index, argument in enumerate(argv))


def _profile_problems(profile, tools):
    where = f"profile {profile['id']}"
    tool = tools[profile["tool"]]
    problems = []
    if tool["status"] != "adopted":
        problems.append(f"{where}: {tool['id']} is {tool['status']}; only an adopted tool may have profiles")
    if tool["runs_in"] != "session":
        problems.append(f"{where}: {tool['id']} does not run in a session")
    argv = profile.get("argv")
    if argv is None:
        if tool["install"]["method"] != "bundled":
            problems.append(f"{where}: only the bundled tool has built-in checks")
        return problems
    names = {name for text in argv for name in registry_module.placeholders(text)}
    layer = profile["layer"]
    if not (names & set(_TARGET_PLACEHOLDERS[layer]) or any(name.startswith("files:") for name in names)):
        problems.append(f"{where}: the command never receives the target the guard checked "
                        f"(use {' or '.join('{' + name + '}' for name in _TARGET_PLACEHOLDERS[layer])})")
    if profile["requests"]["mode"] == "rate" and not names & {"rate", "rate_count"}:
        problems.append(f"{where}: the command never receives the approved rate")
    if profile.get("excludes") and "exclude_file" not in names:
        problems.append(f"{where}: the profile says it can skip excluded addresses but never receives them")
    if layer in ("network", "application") and profile["risk"] in ("passive",):
        problems.append(f"{where}: a profile that connects to the target cannot be passive")

    for argument in argv[1:]:
        if registry_module.placeholders(argument):
            continue
        if layer != "code" and _names_a_place(argument):
            problems.append(f"{where}: {argument!r} names a target of its own; a target may only come from "
                            "the scope guard")
        if layer == "code" and (argument.startswith(("/", "~")) or ".." in argument.split("/")):
            problems.append(f"{where}: {argument!r} names a path of its own; a path may only come from "
                            "the scope guard")

    denied = DENIED.get(tool["id"])
    if denied:
        for argument in argv:
            bare = argument.split("=")[0]
            if bare in denied["exact"] or any(argument.startswith(prefix) for prefix in denied["prefix"]):
                problems.append(f"{where}: {argument!r} is not allowed for {tool['id']}: {denied['why']}")
    for flag, wanted, reason in REQUIRED.get(tool["id"], ()):
        if not _follows(argv, flag, wanted):
            shown = flag if wanted is None else f"{flag} {wanted}"
            problems.append(f"{where}: {shown!r} is required for {tool['id']}: {reason}")

    if tool["id"] == "nuclei":
        excluded = argv[argv.index("-etags") + 1].split(",") if "-etags" in argv[:-1] else []
        missing = [tag for tag in NUCLEI_EXCLUDED_TAGS if tag not in excluded]
        if missing:
            problems.append(f"{where}: -etags must leave out {', '.join(missing)}")
        for name, wanted in NUCLEI_ENVIRONMENT.items():
            value = profile.get("env", {}).get(name)
            if value is None or (wanted is not None and value != wanted):
                problems.append(f"{where}: env must set {name}" + (f" to {wanted}" if wanted else ""))
        if not profile.get("any_path"):
            problems.append(f"{where}: Nuclei requests paths of its own choosing, so any_path must be true")
    if tool["id"] == "nmap":
        if "--script" in argv[:-1]:
            expression = argv[argv.index("--script") + 1]
            words = re.findall(r"[a-z-]+", expression.lower())
            banned = [word for word in NMAP_SCRIPT_BANNED if word in words]
            if banned or "safe" not in words or "not external" not in expression.lower():
                problems.append(f"{where}: the script selection must be limited to safe scripts, must leave out "
                                f"external ones and may not name {', '.join(NMAP_SCRIPT_BANNED)}")
        if profile.get("parser"):
            problems.append(f"{where}: Nmap's output is kept as evidence and not parsed; see its licence note")
    if tool["id"] == "gitleaks" and "git" in argv[1:2] and ("repository" not in names or "path" in names):
        problems.append(f"{where}: Gitleaks reads history by running Git in the directory it is given, and Git "
                        "obeys that repository's own settings, which can run programs; give it {repository}, "
                        "the clean copy, and never {path}")
    if tool["id"] == "gitleaks" and any(profile.get("env", {}).get(name) != value
                                        for name, value in GITLEAKS_ENVIRONMENT.items()):
        problems.append(f"{where}: env must set GITLEAKS_CONFIG_TOML to Gitleaks' own rules, so that a "
                        ".gitleaks.toml in the scanned project is not applied")
    if tool["id"] == "gitleaks":
        chosen = "--log-opts={history_options}"
        if ("git" in argv[1:2]) != (chosen in argv) or any(
                argument.startswith("--log-opts") and argument != chosen for argument in argv):
            problems.append(f"{where}: which commits a history scan reads is for the runner to say, so that "
                            f"none is left out; a history profile passes {chosen} and no other --log-opts")
    if tool["id"] == "osv-scanner" and "api.osv.dev" not in profile.get("external_services", []):
        problems.append(f"{where}: OSV-Scanner sends package names to api.osv.dev; declare it")
    if tool["id"] == "osv-scanner":
        named = sorted(argv[index + 1] for index, argument in enumerate(argv[:-1]) if argument == "--x-plugins")
        other = [argument for argument in argv
                 if argument.split("=")[0] in _OSV_PLUGIN_OPTIONS and argument != "--x-plugins"]
        if named != sorted(OSV_PLUGINS) or other:
            problems.append(f"{where}: OSV-Scanner must be given "
                            + " and ".join(f"--x-plugins {name}" for name in OSV_PLUGINS)
                            + " and no other choice of plugins: its other readers send file names, hashes "
                              "and commit ids to api.osv.dev")
    if tool["id"] == "zizmor" and "--offline" not in argv and not profile.get("external_services"):
        problems.append(f"{where}: zizmor must run with --offline, or declare the service it contacts")
    if tool["id"] == "zizmor" and names & {"path", "repository"}:
        problems.append(f"{where}: given a directory, zizmor follows a file that is a link out of it and passes "
                        "over what .gitignore names; hand it the files with {files:PATTERN} instead")
    return problems


def problems(raw):
    """Every way the parsed registry breaks the intake rules. It must already be structurally sound."""
    found = []
    tools = {tool["id"]: tool for tool in raw["tools"]}
    adopted = [tool for tool in raw["tools"] if tool["status"] == "adopted"]
    # Data that another tool reads, such as a template set, is proved by that tool's detector check.
    covered = {needed for tool in adopted if tool.get("detector") for needed in tool.get("requires", [])}
    for tool in adopted:
        found += _tool_problems(tool, covered)
    for profile in raw["profiles"]:
        found += _profile_problems(profile, tools)
    return found
