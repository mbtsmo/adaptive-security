"""Tell when a pinned tool has a newer release.

This only reports. Moving a pin is a person's decision, made through the steps
in references/TOOL-INTAKE.md: read the changes and the licence, change the pin,
install it and pass the detector check. For the pins that scripts/update_pins.py
knows (references/pins.json), the weekly pin-update job prepares that change and
tests it; the weekly watch leaves those tools out and reports the rest.

Everything read from the internet here is treated as untrusted: a version is
used only if it is plain digits and dots, and a commit only if it is 40 hex
characters. Nothing fetched is ever run.
"""

import json
import os
import re
import subprocess
import urllib.error
import urllib.request

from . import jsonio
from .errors import AsecError

_STABLE = re.compile(r"^v?(\d+(?:\.\d+){1,3})\Z")
_COMMIT = re.compile(r"^[0-9a-f]{40}\Z")
CURRENT, NEWER, UNKNOWN, NOT_WATCHED = "current", "newer", "unknown", "not-watched"


class WatchError(AsecError):
    """An upstream could not be asked."""


def version_key(text):
    """`v3.11.1` as (3, 11, 1); None for anything that is not a plain release number."""
    match = _STABLE.match(text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def fetch_json(url, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": "asec-pin-watch", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read(4 * 1024 * 1024))
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise WatchError(f"{url}: {error}") from None


def list_tags(url, timeout=120):
    """{tag: commit} for a Git repository, with annotated tags followed to their commit."""
    try:
        done = subprocess.run(["git", "ls-remote", "--tags", url], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, check=False,
                              env={"PATH": "/usr/local/bin:/usr/bin:/bin", "GIT_TERMINAL_PROMPT": "0",
                                   **{key: value for key, value in os.environ.items()
                                      if key.lower() in ("https_proxy", "http_proxy", "no_proxy", "ssl_cert_file",
                                                         "git_ssl_cainfo", "home")}})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise WatchError(f"{url}: {error}") from None
    if done.returncode != 0:
        raise WatchError(f"{url}: git ls-remote failed")
    tags = {}
    for line in done.stdout.splitlines():
        commit, _, ref = line.partition("\t")
        if not ref.startswith("refs/tags/") or not _COMMIT.match(commit):
            continue
        name = ref[len("refs/tags/"):]
        if name.endswith("^{}"):
            tags[name[:-3]] = commit                    # the commit an annotated tag points at
        else:
            tags.setdefault(name, commit)
    return tags


def _newest(tags):
    stable = {name: commit for name, commit in tags.items() if version_key(name)}
    if not stable:
        return None, None
    name = max(stable, key=version_key)
    return name, stable[name]


def latest(tool, *, json_fetcher=fetch_json, tag_lister=list_tags):
    """(latest release, its commit or None) for a tool, or (None, None) when it is not watched."""
    install = tool.install
    method = install["method"]
    if method == "go-install":
        data = json_fetcher(f"https://proxy.golang.org/{install['module']}/@latest")
        version = data.get("Version") if isinstance(data, dict) else None
        return (version, None) if version_key(version) else (None, None)
    if method == "pip":
        data = json_fetcher(f"https://pypi.org/pypi/{install['package']}/json")
        version = data.get("info", {}).get("version") if isinstance(data, dict) else None
        return (version, None) if version_key(version) else (None, None)
    if method == "git":
        return _newest(tag_lister(install["url"]))
    if method in ("github-action", "manual") and install.get("repository"):
        return _newest(tag_lister(f"https://github.com/{install['repository']}"))
    return None, None


def _pinned(tool):
    install = tool.install
    return install.get("version") or install.get("tag")


def outdated(tools, tool_ids=None, skip=(), **fetchers):
    """One row for each adopted tool: its pin, the latest release and whether that is newer.

    `tool_ids` narrows the rows to those tools; `skip` leaves tools out.
    """
    rows = []
    for tool in tools.tools.values():
        if tool.status != "adopted" or (tool_ids and tool.id not in tool_ids) or tool.id in skip:
            continue
        pinned = _pinned(tool)
        row = {"tool": tool.id, "name": tool.name, "pinned": pinned, "latest": None, "commit": None,
               "state": NOT_WATCHED, "note": ""}
        if pinned is None:
            row["note"] = "a system package or part of asec; nothing to watch here"
        else:
            try:
                row["latest"], row["commit"] = latest(tool, **fetchers)
            except WatchError as error:
                row["state"], row["note"] = UNKNOWN, str(error)[:200]
            else:
                if row["latest"] is None:
                    row["state"], row["note"] = UNKNOWN, "no plain release number was found upstream"
                elif version_key(row["latest"]) > (version_key(pinned) or ()):
                    row["state"] = NEWER
                else:
                    row["state"] = CURRENT
        rows.append(row)
    return rows


def fingerprint(rows):
    """Identifies one set of available updates, so the same news is reported once."""
    news = sorted(f"{row['tool']}@{row['latest']}" for row in rows if row["state"] == NEWER)
    return jsonio.sha256_hex(jsonio.canonical(news))[:16] if news else ""


def report(rows):
    """The updates as Markdown, built only from registry names and checked version text."""
    newer = [row for row in rows if row["state"] == NEWER]
    lines = ["Newer releases exist for these pinned tools. Nothing has been changed.", "",
             "| Tool | Pinned | Latest | Commit of the latest tag |", "| --- | --- | --- | --- |"]
    for row in newer:
        lines.append(f"| {row['name']} (`{row['tool']}`) | `{row['pinned']}` | `{row['latest']}` | "
                     f"{'`' + row['commit'] + '`' if row['commit'] else 'look it up when pinning'} |")
    lines += ["", "To adopt one, follow `references/TOOL-INTAKE.md`: read what changed and check the licence "
                  "is still the same, change the pin in `tools/registry.json`, run `scripts/asec tools install` "
                  "and `scripts/asec tools check`, and open a pull request with the output. Verify the commit "
                  "yourself; the one above is only what the remote reported.",
              "", "Closing this issue declines these releases. The next issue opens when a newer one appears."]
    unknown = [row for row in rows if row["state"] == UNKNOWN]
    if unknown:
        lines += ["", "Could not be checked this time: " + ", ".join(f"`{row['tool']}`" for row in unknown) + "."]
    return "\n".join(lines) + "\n"
