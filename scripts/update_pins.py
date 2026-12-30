#!/usr/bin/env python3
"""Check every pinned tool and source in references/pins.json for a newer release.

  update_pins.py                    report what is newer; change nothing
  update_pins.py --apply            rewrite the pins that are safe to update
  update_pins.py --accept NAME ...  also apply NAME after a person reviewed it

Safe to update means a newer release in the same major version of a pin that
is not marked "update": "manual". Left for review, and applied only with
--accept: a new major version, a manual pin, and a release tag that now points
at a different commit than the one pinned (which a normal release never does).

Each pin is stated in one place. A tool that asec installs or describes is
pinned in tools/registry.json: its entry in pins.json names the tool under
"tools" and carries no version, commit or digest of its own. Anything else (an
action this repository's workflows use, a source a guide was adapted from) is
pinned in pins.json itself.

An update writes the new value where the pin is stated, and rewrites the old
tag, commit or digest wherever else it appears in the repository's tracked
files (references/upstream/ excepted). After a change to tools/registry.json it
regenerates references/TOOLS.md with `scripts/asec tools doc --write`, which
needs Python 3.11 or newer. It installs and runs nothing else: test the result
before merging it.

Any lookup that fails is an error, never "no update". Nothing is applied
unless every lookup succeeded.

  update_pins.py --apply --write-plan FILE   also write down what was applied
  update_pins.py --apply --plan FILE         apply exactly that, asking no upstream

A plan carries the new values and nothing else. Applying one makes the same
change again on another checkout of the same commit, so the job that tests an
update and the job that proposes it work on the same thing, and the job that
may write to the repository never reads an answer from an upstream. A plan is
held to the same rules as a lookup: every value must look like what it stands
for, a release must be newer than the pinned one, and an update that needs a
person's review is refused unless it is named with --accept.

Exit codes: 0 everything is current; 2 at least one pin is behind (applied or
waiting for review); 1 error.
"""

import argparse
import copy
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS_PATH = ROOT / "references" / "pins.json"
REGISTRY = "tools/registry.json"    # where the tools asec installs are pinned
CATALOGUE = "references/TOOLS.md"   # generated from the registry, never edited
SKIP_PREFIXES = ("references/upstream/",)
RELEASE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
GO_SUM = re.compile(r"^h1:[A-Za-z0-9+/]{43}=$")
# What a new value must look like before it is written anywhere. An upstream decides these values, so
# nothing else is taken from one: not into a file, a summary or a workflow output.
SHAPES = {"tag": RELEASE, "version": RELEASE, "commit": re.compile(r"^[0-9a-f]{40}$"), "h1": GO_SUM,
          "digest": re.compile(r"^sha256:[0-9a-f]{64}$")}
HTTP_TIMEOUT = 60
# The fields each kind of pin states. Only these kinds can be stated in the registry.
IN_REGISTRY = {"git-tag": ("tag", "commit"), "go-module": ("version", "h1"), "container": ("digest",)}


class PinError(Exception):
    pass


def release_key(tag):
    match = RELEASE.fullmatch(tag)  # the whole text: "$" alone would let a trailing newline through
    return tuple(int(part) for part in match.groups()) if match else None


def http_get(url, headers=None, method="GET"):
    request = urllib.request.Request(url, headers={"User-Agent": "adaptive-security-pin-check", **(headers or {})},
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return response.read(5 * 1024 * 1024), response.headers
    except (urllib.error.URLError, OSError) as exc:
        raise PinError(f"{method} {url}: {exc}") from None


def ls_remote(repo, option=None, pattern=None):
    command = ["git", "ls-remote", *([option] if option else []), f"https://github.com/{repo}",
               *([pattern] if pattern else [])]
    result = subprocess.run(command, check=False,
                            capture_output=True, text=True, timeout=120,
                            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if result.returncode != 0:
        raise PinError(f"git ls-remote {repo}: {result.stderr.strip()}")
    return result.stdout


class Lookups:
    """Network lookups, kept together so tests can replace them."""

    def git_tags(self, repo):
        """Return {tag: commit} for release tags, with annotated tags peeled."""
        tags = {}
        for line in ls_remote(repo, "--tags").splitlines():
            sha, _, ref = line.partition("\t")
            name = ref.removeprefix("refs/tags/")
            if name.endswith("^{}"):
                tags[name[:-3]] = sha  # the commit an annotated tag points at
            else:
                tags.setdefault(name, sha)
        return {tag: sha for tag, sha in tags.items() if release_key(tag)}

    def git_head(self, repo):
        out = ls_remote(repo, pattern="HEAD")
        sha = out.split("\t", 1)[0].strip()
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise PinError(f"git ls-remote {repo} HEAD returned no commit")
        return sha

    @staticmethod
    def go_path(module):
        """A module path as Go's proxy and checksum database spell it: "!" and the lower-case letter for a capital."""
        return re.sub("[A-Z]", lambda letter: "!" + letter.group().lower(), module)

    def go_versions(self, module):
        body, _ = http_get(f"https://proxy.golang.org/{self.go_path(module)}/@v/list")
        return [line for line in body.decode("utf-8", errors="replace").split() if release_key(line)]

    def go_sum(self, module, version):
        """Return the hash Go's checksum database records for a module version (the h1: of its go.sum line)."""
        body, _ = http_get(f"https://sum.golang.org/lookup/{self.go_path(module)}@{version}")
        for line in body.decode("utf-8", errors="replace").splitlines():
            parts = line.split(" ")
            if parts[:2] == [module, version] and len(parts) == 3 and GO_SUM.fullmatch(parts[2]):
                return parts[2]
        raise PinError(f"sum.golang.org records no hash for {module}@{version}")

    def container_digest(self, registry, image, tag):
        body, _ = http_get(f"https://{registry}/token?scope=repository:{image}:pull")
        try:
            token = json.loads(body)["token"]
        except (ValueError, KeyError, TypeError):
            raise PinError(f"{registry} returned no pull token for {image}") from None
        _, headers = http_get(
            f"https://{registry}/v2/{image}/manifests/{tag}", method="HEAD",
            headers={"Authorization": f"Bearer {token}",
                     "Accept": "application/vnd.oci.image.index.v1+json, "
                               "application/vnd.docker.distribution.manifest.list.v2+json"})
        digest = headers.get("Docker-Content-Digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise PinError(f"{registry}/{image}:{tag} returned no digest")
        return digest


def registry_tools(root):
    """Return {tool id: its install block} as tools/registry.json states them."""
    try:
        tools = json.loads((root / REGISTRY).read_text(encoding="utf-8"))["tools"]
        return {tool["id"]: tool["install"] for tool in tools}
    except (OSError, ValueError, KeyError, TypeError):
        raise PinError(f"cannot read the tools in {REGISTRY}") from None


def stated(name, pin, tool, install):
    """Return the values tools/registry.json states for one tool of a pin."""
    kind = pin["kind"]
    try:
        if kind == "git-tag":
            source = install.get("repository") or install["url"].removeprefix("https://github.com/")
            wanted, values = pin["repo"], {"tag": install["tag"], "commit": install["commit"]}
        elif kind == "go-module":
            source, wanted = install["module"], pin["module"]
            values = {"version": install["version"], "h1": install["h1"]}
        else:
            source, wanted = install["image"]["name"], f"{pin['registry']}/{pin['image']}"
            values = {"digest": install["image"]["digest"]}
    except (KeyError, TypeError, AttributeError):
        raise PinError(f"{name}: {REGISTRY} does not pin the tool {tool!r} as a {kind}") from None
    if source != wanted:
        raise PinError(f"{name}: {REGISTRY} takes the tool {tool!r} from {source}, not from {wanted}")
    return values


def resolve(pins, root):
    """Return a copy of the pins with the values tools/registry.json states filled in."""
    resolved, tools = {}, None
    for name, entry in pins.items():
        pin = copy.deepcopy(entry)
        if "tools" in pin:
            fields = IN_REGISTRY.get(pin.get("kind"))
            if fields is None:
                raise PinError(f"{name}: a {pin.get('kind')} pin cannot be stated in {REGISTRY}")
            repeated = [field for field in fields if field in pin]
            if repeated:
                raise PinError(f"{name}: its {repeated[0]} is stated in {REGISTRY}; remove it from pins.json")
            if not isinstance(pin["tools"], list) or not pin["tools"]:
                raise PinError(f"{name}: \"tools\" must list at least one tool of {REGISTRY}")
            tools = registry_tools(root) if tools is None else tools
            missing = [tool for tool in pin["tools"] if tool not in tools]
            if missing:
                raise PinError(f"{name}: {REGISTRY} has no tool {missing[0]!r}")
            found = [stated(name, pin, tool, tools[tool]) for tool in pin["tools"]]
            if any(values != found[0] for values in found):
                raise PinError(f"{name}: the tools {', '.join(pin['tools'])} do not agree in {REGISTRY}")
            pin.update(found[0])
        resolved[name] = pin
    return resolved


def newest(candidates):
    """Return the highest release among candidate tags, or None."""
    ranked = sorted((release_key(tag), tag) for tag in candidates if release_key(tag))
    return ranked[-1][1] if ranked else None


def change_for(name, pin, new):
    """Describe one update of a pin: what it replaces, and whether a person has to review it first.

    `new` holds the new values, from a lookup or from a plan. Nothing else decides what may be applied.
    """
    kind, manual = pin.get("kind"), pin.get("update") == "manual"
    if not isinstance(new, dict) or not new:
        raise PinError(f"{name}: an update must name the values it sets")
    for field, value in new.items():
        if field not in SHAPES:
            raise PinError(f"{name}: an update cannot set {field!r:.40}")
        if not (isinstance(value, str) and SHAPES[field].fullmatch(value)):
            raise PinError(f"{name}: the upstream gave a {field} that does not look like one: {value!r:.80}")
    if all(pin.get(field) == value for field, value in new.items()):
        raise PinError(f"{name}: the update changes nothing; it was made for another state of the pins")
    fields, why, link = set(new), "marked for manual review" if manual else "", None
    if kind == "git-tag" and fields == {"tag", "commit"}:
        if release_key(new["tag"]) <= release_key(pin["tag"]):
            raise PinError(f"{name}: {new['tag']} is not newer than the pinned {pin['tag']}")
        if release_key(new["tag"])[0] != release_key(pin["tag"])[0]:
            why = "new major version"
        old, label = pin["tag"], new["tag"]
        link = f"https://github.com/{pin['repo']}/compare/{pin['tag']}...{new['tag']}"
    elif kind == "git-tag" and fields == {"commit"}:
        old, label = pin["commit"], new["commit"]
        why = (f"tag {pin['tag']} now points at a different commit than the one pinned; "
               "a release tag should never move, so find out why before accepting")
    elif kind == "git-head" and fields == {"commit"}:
        old, label, why = pin["commit"][:12], new["commit"][:12], "marked for manual review"
        link = f"https://github.com/{pin['repo']}/compare/{pin['commit']}...{new['commit']}"
    elif kind == "go-module" and fields == ({"version", "h1"} if "h1" in pin else {"version"}):
        # A Go module keeps one major version for as long as it keeps its path.
        if release_key(new["version"]) <= release_key(pin["version"]) \
                or release_key(new["version"])[0] != release_key(pin["version"])[0]:
            raise PinError(f"{name}: {new['version']} is not a newer release of the pinned {pin['version']}")
        old, label = pin["version"], new["version"]
    elif kind == "container" and fields == {"digest"}:
        old, label = pin["digest"][:19], new["digest"][:19]
    else:
        raise PinError(f"{name}: a {kind} pin cannot be given {', '.join(sorted(fields))}")
    change = {"name": name, "note": pin.get("note", ""), "old": old, "new": label, "auto": not why, "why": why,
              "set": dict(new)}
    if link:
        change["link"] = link
    return change


def plan(pins, lookups):
    """Ask the upstreams. Return a list of changes: dicts with name, old, new, auto, why and set."""
    changes = []
    for name, pin in pins.items():
        kind, new = pin.get("kind"), None
        if kind == "git-tag":
            tags = lookups.git_tags(pin["repo"])
            latest = newest(tags)
            if latest is None:
                raise PinError(f"{name}: no release tags found in {pin['repo']}")
            if pin["tag"] in tags and tags[pin["tag"]] != pin["commit"]:
                new = {"commit": tags[pin["tag"]]}
            elif release_key(latest) > release_key(pin["tag"]):
                new = {"tag": latest, "commit": tags[latest]}
        elif kind == "git-head":
            head = lookups.git_head(pin["repo"])
            if head != pin["commit"]:
                new = {"commit": head}
        elif kind == "go-module":
            current = release_key(pin["version"])
            same_major = [v for v in lookups.go_versions(pin["module"]) if release_key(v)[0] == current[0]]
            latest = newest(same_major)
            if latest is None:
                raise PinError(f"{name}: the Go module proxy lists no releases for {pin['module']}")
            if release_key(latest) > current:
                new = {"version": latest}
                if "h1" in pin:  # the installer refuses a module whose hash is not the pinned one
                    new["h1"] = lookups.go_sum(pin["module"], latest)
        elif kind == "container":
            digest = lookups.container_digest(pin["registry"], pin["image"], pin["tag"])
            if digest != pin["digest"]:
                new = {"digest": digest}
        else:
            raise PinError(f"{name}: unknown pin kind {kind!r}")
        if new:
            changes.append(change_for(name, pin, new))
    return changes


def read_plan(path, pins):
    """Return (changes, date) from a plan that an earlier run wrote with --write-plan."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise PinError(f"cannot read the plan {path}") from None
    if not isinstance(raw, dict) or set(raw) != {"date", "set"} or not isinstance(raw["set"], dict) \
            or not (isinstance(raw["date"], str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw["date"])):
        raise PinError(f"{path} is not a plan this script wrote")
    unknown = sorted(set(raw["set"]) - set(pins))
    if unknown:
        raise PinError(f"the plan names no pin: {', '.join(unknown)[:200]}")
    return [change_for(name, pins[name], new) for name, new in raw["set"].items()], raw["date"]


def replace_release(line, old, new):
    return re.sub(rf"(?<![\w.-]){re.escape(old)}(?!\d)", new, line)


def rewrite(text, pin, new, today):
    """Return text with one pin's old values replaced by the new ones."""
    anchors = pin.get("anchors", [])
    old_commit, new_commit = pin.get("commit"), new.get("commit")
    old_release = pin.get("tag") if pin["kind"] == "git-tag" else pin.get("version")
    new_release = new.get("tag") or new.get("version")
    lines = []
    for original in text.split("\n"):
        line = original
        had_commit = bool(old_commit and new_commit and old_commit in line)
        if had_commit:
            line = line.replace(old_commit, new_commit)
        if old_release and new_release and (had_commit or any(anchor in line for anchor in anchors)):
            line = replace_release(line, old_release, new_release)
        lines.append(line)
    text = "\n".join(lines)
    if new.get("digest") and pin["digest"] in text:
        text = text.replace(pin["digest"], new["digest"])
        text = re.sub(r"(resolved to a digest on )\d{4}-\d{2}-\d{2}", rf"\g<1>{today}", text)
    return text


def set_in_registry(text, tool, old, new):
    """Return the registry's text with one tool's pinned values replaced.

    The file is laid out by hand, so it is edited as text: between this tool's
    "id" and the next one, each old value must appear exactly once.
    """
    profiles = text.find('"profiles"')
    start = text.find(f'"id": {json.dumps(tool)},')
    if start < 0 or 0 <= profiles < start:
        raise PinError(f"{REGISTRY}: the tool {tool!r} was not found")
    end = text.find('"id": ', start + 1)
    end = len(text) if end < 0 else end
    block = text[start:end]
    for field, value in new.items():
        was = f'"{field}": {json.dumps(old[field])}'
        if block.count(was) != 1:
            raise PinError(f"{REGISTRY}: expected {was} exactly once under the tool {tool!r}")
        block = block.replace(was, f'"{field}": {json.dumps(value)}')
    return text[:start] + block + text[end:]


def check_registry_edit(before, after, wanted):
    """Refuse an edit of the registry that changed anything but the wanted values."""
    expected = json.loads(before)
    for tool in expected["tools"]:
        for field, value in wanted.get(tool["id"], {}).items():
            holder = tool["install"]["image"] if field == "digest" else tool["install"]
            holder[field] = value
    try:
        same = json.loads(after) == expected
    except ValueError:
        same = False
    if not same:
        raise PinError(f"the edit of {REGISTRY} would change more than the pins; nothing was written")


def regenerate_catalogue(root):
    """Rewrite references/TOOLS.md from the registry, with asec's own generator."""
    command = [sys.executable, str(root / "scripts" / "asec"), "tools", "doc", "--write"]
    try:
        failed = subprocess.run(command, check=False, cwd=root, capture_output=True, timeout=120).returncode != 0
    except (OSError, subprocess.SubprocessError):
        failed = True
    if failed:
        raise PinError(f"{REGISTRY} was updated, but {CATALOGUE} could not be regenerated from it. "
                       "Run with Python 3.11 or newer: scripts/asec tools doc --write")


def tracked_files(root):
    """Yield the tracked files an update may rewrite as plain text."""
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=False, capture_output=True, timeout=60)
    if out.returncode != 0:
        raise PinError("git ls-files failed; run this inside the repository")
    apart = (PINS_PATH.relative_to(ROOT).as_posix(), REGISTRY, CATALOGUE)  # each is written by a rule of its own
    for rel in out.stdout.decode("utf-8").split("\0"):
        if rel and rel not in apart and not rel.startswith(SKIP_PREFIXES):
            yield root / rel


def apply(changes, data, pins, root, today, catalogue=regenerate_catalogue):
    """Write the given changes: tracked files, then the registry or the pins file, whichever states each pin."""
    files = {}
    for path in tracked_files(root):
        try:
            files[path] = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
    in_registry = {}  # tool id -> the values to set there
    for change in changes:
        pin = pins[change["name"]]
        for path, text in files.items():
            files[path] = rewrite(text, pin, change["set"], today)
        if "tools" in pin:
            for tool in pin["tools"]:
                in_registry.setdefault(tool, {}).update(change["set"])
        else:
            data["pins"][change["name"]].update(change["set"])
    registry = None
    if in_registry:
        before = registry = (root / REGISTRY).read_text(encoding="utf-8")
        for change in changes:
            pin = pins[change["name"]]
            for tool in pin.get("tools", ()):
                registry = set_in_registry(registry, tool, pin, change["set"])
        check_registry_edit(before, registry, in_registry)
    for path, text in files.items():
        if text != path.read_text(encoding="utf-8"):
            path.write_text(text, encoding="utf-8")
    (root / PINS_PATH.relative_to(ROOT)).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if registry is not None:
        (root / REGISTRY).write_text(registry, encoding="utf-8")
        catalogue(root)


def summarize(applied, waiting, total, did_apply):
    lines = []
    if applied:
        lines.append("### Updated" if did_apply else "### Newer releases (safe to update)")
        for c in applied:
            link = f" ([what changed]({c['link']}))" if c.get("link") else ""
            lines.append(f"- **{c['name']}**: {c['old']} → {c['new']}{link}." + (f" {c['note']}" if c["note"] else ""))
        lines.append("")
    if waiting:
        lines.append("### Needs a person to review (not applied)")
        for c in waiting:
            link = f" ([what changed]({c['link']}))" if c.get("link") else ""
            lines.append(f"- **{c['name']}**: {c['old']} → {c['new']}{link}. Reason: {c['why']}. {c['note']}".rstrip())
            lines.append(f"  After reviewing: `python3 scripts/update_pins.py --apply --accept {c['name']}`")
        lines.append("")
    if total is not None:
        lines.append(f"{total - len(applied) - len(waiting)} of {total} pins are current.")
    return "\n".join(lines) + "\n"


def main(argv=None, lookups=None, root=ROOT, catalogue=regenerate_catalogue):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="rewrite the pins that are safe to update")
    parser.add_argument("--accept", nargs="+", default=[], metavar="NAME",
                        help="also apply these pins, after a person reviewed them")
    parser.add_argument("--plan", metavar="FILE",
                        help="apply exactly the updates in FILE, which --write-plan wrote; no upstream is asked")
    parser.add_argument("--write-plan", metavar="FILE", help="write the updates this run applies to FILE")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    parser.add_argument("--outputs", help="append applied=, applied_key=, review= and review_key= lines to this file")
    args = parser.parse_args(argv)

    try:
        pins_file = root / PINS_PATH.relative_to(ROOT)
        data = json.loads(pins_file.read_text(encoding="utf-8"))
        if data.get("schema") != 2 or not isinstance(data.get("pins"), dict):
            raise PinError(f"unsupported pins file {pins_file}")
        unknown = sorted(set(args.accept) - set(data["pins"]))
        if unknown:
            raise PinError(f"--accept names no pin: {', '.join(unknown)}")
        pins = resolve(data["pins"], root)
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        if args.plan:
            changes, today = read_plan(args.plan, pins)
        else:
            changes = plan(pins, lookups or Lookups())
        for change in changes:
            if change["name"] in args.accept:
                change["auto"] = True
        applied = [c for c in changes if c["auto"]]
        waiting = [c for c in changes if not c["auto"]]
        if args.plan and waiting:  # a plan is applied whole or not at all
            raise PinError(f"the plan holds an update that needs a person's review: {waiting[0]['name']} "
                           f"({waiting[0]['why']})")
        if args.apply and applied:
            apply(applied, data, pins, root, today, catalogue)
        if args.write_plan:
            written = {"date": today, "set": {c["name"]: c["set"] for c in applied}}
            Path(args.write_plan).write_text(json.dumps(written, indent=2) + "\n", encoding="utf-8")
    except (PinError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    summary = summarize(applied, waiting, None if args.plan else len(data["pins"]), args.apply)
    print(summary, end="")
    if args.summary:
        Path(args.summary).write_text(summary, encoding="utf-8")
    if args.outputs:
        def key(some):  # names one set of releases, so the same news is proposed or listed once
            return ",".join(sorted(f"{c['name']}@{c['new']}" for c in some))
        did_apply = bool(args.apply and applied)
        with open(args.outputs, "a", encoding="utf-8") as handle:
            handle.write(f"applied={'true' if did_apply else 'false'}\n"
                         f"applied_key={key(applied) if did_apply else ''}\n"
                         f"review={'true' if waiting else 'false'}\nreview_key={key(waiting)}\n")
    return 2 if changes else 0


if __name__ == "__main__":
    sys.exit(main())
