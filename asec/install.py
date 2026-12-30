"""Install the registry's tools at their pinned versions, and check they are still intact.

Nothing here trusts a version a program reports about itself. A Go binary is
checked against the module hash the Go checksum database published, a Git
checkout against its commit ID, a Python package against the release hashes in
a requirements file, and a system package against the minimum version the
registry names. What was installed is written to a manifest, with file hashes,
and the runner checks that manifest again before every run.
"""

import base64
import contextlib
import csv
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import jsonio, timeutil
from .audit import locked
from .errors import InstallError
from .registry import ROOT

SYSTEM_PREFIX = Path("/opt/adaptive-security-tools")
MANIFEST = "manifest.json"
PRESENT, INSTALLED, BLOCKED, FAILED, NOT_HERE = "present", "installed", "blocked", "failed", "not-here"


class Blocked(InstallError):
    """Something outside this program is missing. The tool is not installed, and that is not a pass."""


@dataclass
class Result:
    tool: str
    status: str
    detail: str = ""


def default_prefix(environ=None):
    """Where tools go: $ASEC_TOOLS, else $PREFIX, else /opt/adaptive-security-tools if it can be
    written, else a directory under the user's home."""
    environ = os.environ if environ is None else environ
    for name in ("ASEC_TOOLS", "PREFIX"):
        if environ.get(name):
            return Path(environ[name]).expanduser().resolve()
    if SYSTEM_PREFIX.is_dir() and os.access(SYSTEM_PREFIX, os.W_OK):
        return SYSTEM_PREFIX
    if not SYSTEM_PREFIX.exists() and os.access(SYSTEM_PREFIX.parent, os.W_OK):
        return SYSTEM_PREFIX
    return Path(environ.get("HOME") or Path.home()) / ".local" / "share" / "adaptive-security-tools"


def _run(argv, *, env=None, cwd=None, timeout=1800):
    try:
        done = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=timeout, check=False)
    except FileNotFoundError:
        raise Blocked(f"{argv[0]} is not installed on this machine") from None
    except subprocess.TimeoutExpired:
        raise InstallError(f"{' '.join(map(str, argv[:3]))} ... did not finish in {timeout} seconds") from None
    return done


def _checked(argv, **options):
    done = _run(argv, **options)
    if done.returncode != 0:
        tail = (done.stderr or done.stdout).strip().splitlines()[-6:]
        raise InstallError(f"{' '.join(map(str, argv[:4]))} ... failed:\n    " + "\n    ".join(tail))
    return done.stdout


def _sha256(path):
    return jsonio.sha256_file(path)


# -- manifest ----------------------------------------------------------------

def read_manifest(prefix):
    path = Path(prefix) / MANIFEST
    if not path.exists():
        return {"schema": 1, "tools": {}}
    try:
        manifest = jsonio.read_json(path)
    except Exception as error:
        raise InstallError(f"{path} cannot be read ({error}); run: asec tools install") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("tools"), dict):
        raise InstallError(f"{path} is not an install manifest; run: asec tools install")
    return manifest


def _record(prefix, tool, entry):
    manifest = read_manifest(prefix)
    manifest["tools"][tool.id] = {"pin": tool.pin, "method": tool.install["method"],
                                  "installed": timeutil.iso(timeutil.now_utc()), **entry}
    jsonio.write_json(Path(prefix) / MANIFEST, manifest)


# -- Go modules --------------------------------------------------------------

def go_build_info(binary, *, go="go"):
    """The main package, module, version and module hash recorded inside a Go binary.

    Read with `go version -m`, which inspects the file and never runs it.
    """
    done = _run([go, "version", "-m", str(binary)], timeout=120)
    if done.returncode != 0:
        raise InstallError(f"{binary} is not a Go binary that `go version -m` can read")
    info = {}
    for line in done.stdout.splitlines():
        parts = line.strip().split("\t")
        if parts[0] == "path" and len(parts) >= 2:
            info["package"] = parts[1]
        elif parts[0] == "mod" and len(parts) >= 4:
            info["module"], info["version"], info["h1"] = parts[1], parts[2], parts[3]
    return info


def _go_matches(tool, info):
    install = tool.install
    wanted = {key: install[key] for key in ("package", "module", "version", "h1")}
    return [f"{key} is {info.get(key, 'missing')!r}, pinned {value!r}"
            for key, value in wanted.items() if info.get(key) != value]


def _install_go(tool, prefix, options):
    install = tool.install
    binary = prefix / "bin" / install["binary"]
    go = shutil.which("go")
    if not go:
        raise Blocked(f"Go is needed to build {tool.name}; install Go, then run this again")
    with tempfile.TemporaryDirectory(dir=prefix, prefix=".build-") as staging:
        env = dict(os.environ)
        env.update(GOBIN=staging, GOFLAGS="", GONOSUMDB="", GONOSUMCHECK="", GOPRIVATE="", GOINSECURE="",
                   GONOPROXY="", GOSUMDB="sum.golang.org", GOWORK="off")
        _checked([go, "install", f"{install['package']}@{install['version']}"], env=env,
                 cwd=staging, timeout=options.get("build_timeout", 2400))
        built = Path(staging) / install["binary"]
        if not built.is_file():
            raise InstallError(f"the build did not produce {install['binary']}")
        problems = _go_matches(tool, go_build_info(built, go=go))
        if problems:
            raise InstallError(f"the build of {tool.name} is not the pinned one: " + "; ".join(problems))
        os.chmod(built, 0o755)
        os.replace(built, binary)
    _record(prefix, tool, {"files": {f"bin/{install['binary']}": _sha256(binary)}})
    return INSTALLED, f"{install['version']}, module hash verified"


# -- Git checkouts -----------------------------------------------------------

GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1"}


def _git(directory, *arguments, timeout=1800):
    env = {**os.environ, **GIT_ENV}
    return _checked(["git", "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false",
                     "-C", str(directory), *arguments], env=env, timeout=timeout)


def git_state(directory):
    """(commit, clean) for a checkout, or (None, False) when it is not one."""
    directory = Path(directory)
    if not (directory / ".git").exists():
        return None, False
    try:
        commit = _git(directory, "rev-parse", "HEAD", timeout=60).strip()
        dirty = _git(directory, "status", "--porcelain", "--untracked-files=all", timeout=300).strip()
    except InstallError:
        return None, False
    return commit, not dirty


def _link(prefix, name, target):
    link = prefix / "bin" / name
    staged = prefix / "bin" / f".{name}.new"
    with contextlib.suppress(FileNotFoundError):
        staged.unlink()
    os.symlink(target, staged)
    os.replace(staged, link)


def _install_git(tool, prefix, options):
    install = tool.install
    target = prefix / install["directory"]
    commit, clean = git_state(target)
    status = PRESENT
    if commit != install["commit"] or not clean:                # includes a first install
        staging = Path(tempfile.mkdtemp(dir=prefix, prefix=f".{install['directory']}-"))
        try:
            _git(staging, "init", "-q")
            _git(staging, "remote", "add", "origin", install["url"])
            _git(staging, "fetch", "-q", "--depth", "1", "origin", install["commit"])
            _git(staging, "checkout", "-q", "--detach", "FETCH_HEAD")
            fetched, clean = git_state(staging)
            if fetched != install["commit"] or not clean:
                raise InstallError(f"{install['url']} gave commit {fetched}, pinned {install['commit']}")
            old = None
            if target.exists():
                old = Path(tempfile.mkdtemp(dir=prefix, prefix=".old-"))
                os.replace(target, old / "tree")
            os.replace(staging, target)
            os.chmod(target, 0o755)
            if old is not None:
                shutil.rmtree(old, ignore_errors=True)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        status = INSTALLED
    files = {}
    for name, relative in install.get("links", {}).items():
        source = target / relative
        if not source.is_file():
            raise InstallError(f"{install['directory']}/{relative} is missing from the checkout")
        _link(prefix, name, source)
        files[f"{install['directory']}/{relative}"] = _sha256(source)
    _record(prefix, tool, {"commit": install["commit"], "files": files})
    return status, f"{install['tag']} at {install['commit'][:12]}"


# -- Python packages ---------------------------------------------------------

def _dist_info(venv, package, version):
    name = re.sub(r"[-_.]+", "_", package)
    found = sorted(venv.glob(f"lib/python*/site-packages/{name}-{version}.dist-info")) + \
        sorted(venv.glob(f"Lib/site-packages/{name}-{version}.dist-info"))
    return found[0] if found else None


def package_problems(venv, package, version):
    """Check every file the package's own RECORD lists. Returns what does not match."""
    info = _dist_info(Path(venv), package, version)
    if info is None:
        return [f"{package} {version} is not installed in {venv}"]
    problems = []
    try:
        with open(info / "RECORD", newline="", encoding="utf-8") as handle:
            rows = list(csv.reader(handle))
    except OSError as error:
        return [f"{info / 'RECORD'} cannot be read: {error}"]
    for row in rows:
        if len(row) < 2 or not row[1].startswith("sha256="):
            continue                                    # RECORD itself, and files pip wrote
        path = (info.parent / row[0]).resolve()
        try:
            digest = hashlib.sha256(path.read_bytes()).digest()
        except OSError:
            problems.append(f"{row[0]} is missing")
            continue
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != row[1][len("sha256="):]:
            problems.append(f"{row[0]} was changed after it was installed")
    return problems


def _install_pip(tool, prefix, options):
    install = tool.install
    venv = prefix / "venvs" / tool.id
    requirements = ROOT / install["requirements"]
    wanted = _sha256(requirements)
    binary = venv / "bin" / install["binary"]
    (prefix / "venvs").mkdir(exist_ok=True)
    aside = None
    if venv.exists():                                   # a venv cannot be moved once built, so build in place
        aside = Path(tempfile.mkdtemp(dir=prefix / "venvs", prefix=".old-"))
        os.replace(venv, aside / "venv")
    try:
        _checked([sys.executable, "-m", "venv", str(venv)], timeout=600)
        _checked([str(venv / "bin" / "python"), "-m", "pip", "install", "--disable-pip-version-check",
                  "--no-input", "--no-deps", "--require-hashes", "--only-binary", ":all:",
                  "-r", str(requirements)], timeout=options.get("build_timeout", 1800))
        problems = package_problems(venv, install["package"], install["version"])
        if problems or not binary.is_file():
            raise InstallError(f"{tool.name} did not install as pinned: "
                               + "; ".join(problems or [f"{install['binary']} is missing"]))
    except BaseException:
        shutil.rmtree(venv, ignore_errors=True)
        if aside is not None:
            os.replace(aside / "venv", venv)
        raise
    finally:
        if aside is not None:
            shutil.rmtree(aside, ignore_errors=True)
    _link(prefix, install["binary"], binary)
    info = _dist_info(venv, install["package"], install["version"])
    _record(prefix, tool, {"requirements_sha256": wanted,
                           "files": {str((info / "RECORD").relative_to(prefix)): _sha256(info / "RECORD")}})
    return INSTALLED, f"{install['version']}, release hashes verified"


# -- system packages ---------------------------------------------------------

def _dpkg_version(package):
    if not shutil.which("dpkg-query"):
        return None
    done = _run(["dpkg-query", "-W", "-f=${Status}\t${Version}", package], timeout=60)
    status, _, version = done.stdout.partition("\t")
    return version if done.returncode == 0 and status.endswith("ok installed") else ""


def _apt_install(packages, options):
    command = "apt-get install -y --no-install-recommends " + " ".join(packages)
    if not options.get("system_packages"):
        raise Blocked(f"needs the system package {', '.join(packages)}. Install it yourself, or let this "
                      f"command run `{command}` by adding --system-packages")
    if not shutil.which("apt-get") or (hasattr(os, "geteuid") and os.geteuid() != 0):
        raise Blocked(f"needs the system package {', '.join(packages)}; install it with this machine's "
                      "package manager (this command can only do that as root, with apt-get)")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    done = _run(["apt-get", "install", "-y", "--no-install-recommends", *packages], env=env)
    if done.returncode != 0:
        _run(["apt-get", "update"], env=env)
        _checked(["apt-get", "install", "-y", "--no-install-recommends", *packages], env=env)


def _install_apt(tool, prefix, options):
    install = tool.install
    version = _dpkg_version(install["package"])
    status = PRESENT
    if version == "" or (version is None and not shutil.which(install["binary"])):
        _apt_install([install["package"]], options)
        version = _dpkg_version(install["package"])
        status = INSTALLED
    binary = shutil.which(install["binary"])
    if not binary:
        raise Blocked(f"{install['binary']} is not on the PATH after installing {install['package']}")
    if version:
        newer = _run(["dpkg", "--compare-versions", version, "ge", install["minimum_version"]], timeout=60)
        if newer.returncode != 0:
            raise Blocked(f"{install['package']} {version} is older than the minimum "
                          f"{install['minimum_version']}; upgrade the system package")
    binary = os.path.realpath(binary)
    _record(prefix, tool, {"version": version or "not known: this system has no dpkg",
                           "system_files": {binary: _sha256(binary)}})
    return status, f"{version or 'version not known'} at {binary}"


def _ensure_system(tool, options):
    missing = [package for command, package in tool.system if not shutil.which(command)]
    if missing:
        _apt_install(sorted(set(missing)), options)


# -- entry points ------------------------------------------------------------

_METHODS = {"go-install": _install_go, "git": _install_git, "pip": _install_pip, "apt": _install_apt}


def install(registry, prefix, tool_ids=None, *, system_packages=False, report=None, options=None):
    """Install the adopted session tools, or the ones named. Returns a Result for each."""
    prefix = Path(prefix)
    options = {"system_packages": system_packages, **(options or {})}
    try:
        (prefix / "bin").mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise InstallError(f"cannot write to {prefix} ({error.strerror}); set ASEC_TOOLS to a directory "
                           "you can write to") from None
    results = []
    with locked(prefix / ".install.lock"):
        for tool in registry.install_order(tool_ids):
            method = _METHODS.get(tool.install["method"])
            if tool.status != "adopted":
                result = Result(tool.id, BLOCKED, f"{tool.status}: only adopted tools are installed")
            elif tool.runs_in != "session" or method is None:
                result = Result(tool.id, NOT_HERE, {"github-actions": "runs in GitHub Actions",
                                                    "owner-vm": "runs on the owner's own machine",
                                                    "session": "part of asec"}[tool.runs_in])
            else:
                try:
                    _ensure_system(tool, options)
                    if tool.install["method"] != "git" and not verify(prefix, tool):
                        # The manifest vouches for what is there: same pin, same file hashes.
                        result = Result(tool.id, PRESENT, f"{tool.pin}, unchanged since it was installed")
                    else:
                        result = Result(tool.id, *method(tool, prefix, options))
                except Blocked as error:
                    result = Result(tool.id, BLOCKED, str(error))
                except InstallError as error:
                    result = Result(tool.id, FAILED, str(error))
            results.append(result)
            if report:
                report(result)
    return results


def verify(prefix, tool):
    """Why `tool` cannot be trusted to be the pinned one, as a list. Empty means it can.

    This compares what is on disk with what the installer recorded. It catches a
    tool that was replaced, edited, upgraded by the system or never installed.
    It does not defend against someone who can rewrite the tools directory and
    its manifest together.
    """
    prefix = Path(prefix)
    install_data = tool.install
    method = install_data["method"]
    if method == "bundled":
        return []
    if tool.runs_in != "session" or method not in _METHODS:
        return [f"{tool.name} does not run in a session"]
    try:
        recorded = read_manifest(prefix)["tools"].get(tool.id)
    except InstallError as error:
        return [str(error)]
    hint = f"run: asec tools install {tool.id}"
    if recorded is None:
        return [f"{tool.name} is not installed under {prefix}; {hint}"]
    if recorded.get("pin") != tool.pin:
        return [f"{tool.name} is installed at {recorded.get('pin')}, but the registry pins {tool.pin}; {hint}"]
    problems = []
    for relative, digest in recorded.get("files", {}).items():
        path = prefix / relative
        if not path.is_file():
            problems.append(f"{path} is missing; {hint}")
        elif _sha256(path) != digest:
            problems.append(f"{path} has changed since it was installed; {hint}")
    for path, digest in recorded.get("system_files", {}).items():
        if not os.path.isfile(path):
            problems.append(f"{path} is missing; {hint}")
        elif _sha256(path) != digest:
            problems.append(f"{path} changed since it was checked (a system update?); review it, then {hint}")
    if method == "git":
        commit, clean = git_state(prefix / install_data["directory"])
        if commit != install_data["commit"]:
            problems.append(f"{prefix / install_data['directory']} is at {commit}, not the pinned commit; {hint}")
        elif not clean:
            problems.append(f"{prefix / install_data['directory']} has local changes; {hint}")
    if method == "pip":
        if recorded.get("requirements_sha256") != _sha256(ROOT / install_data["requirements"]):
            problems.append(f"{install_data['requirements']} changed since {tool.name} was installed; {hint}")
        problems += [f"{problem}; {hint}" for problem in
                     package_problems(prefix / "venvs" / tool.id, install_data["package"],
                                      install_data["version"])]
    for command, package in tool.system:
        if not shutil.which(command):
            problems.append(f"{tool.name} needs {command} (system package {package})")
    return problems


def command_path(registry, prefix, name):
    """The file that `{bin:NAME}` stands for, and the tool that provides it."""
    prefix = Path(prefix)
    for tool in registry.tools.values():
        install_data = tool.install
        method = install_data["method"]
        if tool.runs_in != "session":
            continue
        if method in ("go-install", "pip") and install_data["binary"] == name:
            return prefix / "bin" / name, tool
        if method == "git" and name in install_data.get("links", {}):
            return prefix / "bin" / name, tool
        if method == "apt" and install_data["binary"] == name:
            recorded = read_manifest(prefix)["tools"].get(tool.id, {})
            paths = list(recorded.get("system_files", {}))
            return (Path(paths[0]) if paths else None), tool
    raise InstallError(f"no tool in the registry provides the command {name!r}")
