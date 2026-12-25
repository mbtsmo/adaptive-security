#!/usr/bin/env python3
"""Check every pinned tool and source in references/pins.json for a newer release.

  update_pins.py                    report what is newer; change nothing
  update_pins.py --apply            rewrite the pins that are safe to update
  update_pins.py --accept NAME ...  also apply NAME after a person reviewed it

Safe to update means a newer release in the same major version of a pin that
is not marked "update": "manual". Left for review, and applied only with
--accept: a new major version, a manual pin, and a release tag that now points
at a different commit than the one pinned (which a normal release never does).

An update rewrites the old tag, commit or digest wherever it appears in the
repository's tracked files (references/upstream/ excepted) and in pins.json.
It installs and runs nothing: test the result before merging it.

Any lookup that fails is an error, never "no update". Nothing is applied
unless every lookup succeeded.

Exit codes: 0 everything is current; 2 at least one pin is behind (applied or
waiting for review); 1 error.
"""

import argparse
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
SKIP_PREFIXES = ("references/upstream/",)
RELEASE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
HTTP_TIMEOUT = 60


class PinError(Exception):
    pass


def release_key(tag):
    match = RELEASE.match(tag)
    return tuple(int(part) for part in match.groups()) if match else None


def http_get(url, headers=None, method="GET"):
    request = urllib.request.Request(url, headers={"User-Agent": "adaptive-security-pin-check", **(headers or {})},
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return response.read(5 * 1024 * 1024), response.headers
    except (urllib.error.URLError, OSError) as exc:
        raise PinError(f"{method} {url}: {exc}")


def ls_remote(repo, option=None, pattern=None):
    command = ["git", "ls-remote", *([option] if option else []), f"https://github.com/{repo}",
               *([pattern] if pattern else [])]
    result = subprocess.run(command,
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

    def go_versions(self, module):
        body, _ = http_get(f"https://proxy.golang.org/{module}/@v/list")
        return [line for line in body.decode("utf-8").split() if release_key(line)]

    def container_digest(self, registry, image, tag):
        body, _ = http_get(f"https://{registry}/token?scope=repository:{image}:pull")
        try:
            token = json.loads(body)["token"]
        except (ValueError, KeyError, TypeError):
            raise PinError(f"{registry} returned no pull token for {image}")
        _, headers = http_get(
            f"https://{registry}/v2/{image}/manifests/{tag}", method="HEAD",
            headers={"Authorization": f"Bearer {token}",
                     "Accept": "application/vnd.oci.image.index.v1+json, "
                               "application/vnd.docker.distribution.manifest.list.v2+json"})
        digest = headers.get("Docker-Content-Digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise PinError(f"{registry}/{image}:{tag} returned no digest")
        return digest


def newest(candidates):
    """Return the highest release among candidate tags, or None."""
    ranked = sorted((release_key(tag), tag) for tag in candidates if release_key(tag))
    return ranked[-1][1] if ranked else None


def plan(pins, lookups):
    """Return a list of changes: dicts with name, old, new, auto and why."""
    changes = []
    for name, pin in pins.items():
        kind, manual = pin.get("kind"), pin.get("update") == "manual"
        change = None
        if kind == "git-tag":
            tags = lookups.git_tags(pin["repo"])
            latest = newest(tags)
            if latest is None:
                raise PinError(f"{name}: no release tags found in {pin['repo']}")
            if pin["tag"] in tags and tags[pin["tag"]] != pin["commit"]:
                change = {"old": pin["commit"], "new": tags[pin["tag"]], "auto": False,
                          "why": f"tag {pin['tag']} now points at a different commit than the one pinned; "
                                 "a release tag should never move, so find out why before accepting",
                          "set": {"commit": tags[pin["tag"]]}}
            elif release_key(latest) > release_key(pin["tag"]):
                major = release_key(latest)[0] != release_key(pin["tag"])[0]
                change = {"old": pin["tag"], "new": latest, "auto": not (manual or major),
                          "why": "new major version" if major else "marked for manual review" if manual else "",
                          "set": {"tag": latest, "commit": tags[latest]},
                          "link": f"https://github.com/{pin['repo']}/compare/{pin['tag']}...{latest}"}
        elif kind == "git-head":
            head = lookups.git_head(pin["repo"])
            if head != pin["commit"]:
                change = {"old": pin["commit"][:12], "new": head[:12], "auto": False,
                          "why": "marked for manual review", "set": {"commit": head},
                          "link": f"https://github.com/{pin['repo']}/compare/{pin['commit']}...{head}"}
        elif kind == "go-module":
            current = release_key(pin["version"])
            same_major = [v for v in lookups.go_versions(pin["module"]) if release_key(v)[0] == current[0]]
            latest = newest(same_major)
            if latest is None:
                raise PinError(f"{name}: the Go module proxy lists no releases for {pin['module']}")
            if release_key(latest) > current:
                change = {"old": pin["version"], "new": latest, "auto": not manual,
                          "why": "marked for manual review" if manual else "", "set": {"version": latest}}
        elif kind == "container":
            digest = lookups.container_digest(pin["registry"], pin["image"], pin["tag"])
            if digest != pin["digest"]:
                change = {"old": pin["digest"][:19], "new": digest[:19], "auto": not manual,
                          "why": "marked for manual review" if manual else "", "set": {"digest": digest}}
        else:
            raise PinError(f"{name}: unknown pin kind {kind!r}")
        if change:
            changes.append({"name": name, "note": pin.get("note", ""), **change})
    return changes


def replace_release(line, old, new):
    return re.sub(rf"(?<![\w.-]){re.escape(old)}(?!\d)", new, line)


def rewrite(text, pin, new, today):
    """Return text with one pin's old values replaced by the new ones."""
    anchors = pin.get("anchors", [])
    old_commit, new_commit = pin.get("commit"), new.get("commit")
    old_release = pin.get("tag") if pin["kind"] == "git-tag" else pin.get("version")
    new_release = new.get("tag") or new.get("version")
    lines = []
    for line in text.split("\n"):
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


def tracked_files(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, timeout=60)
    if out.returncode != 0:
        raise PinError("git ls-files failed; run this inside the repository")
    pins_rel = PINS_PATH.relative_to(ROOT).as_posix()
    for rel in out.stdout.decode("utf-8").split("\0"):
        if rel and rel != pins_rel and not rel.startswith(SKIP_PREFIXES):
            yield root / rel


def apply(changes, data, root, today):
    """Rewrite tracked files and the pins file for the given changes."""
    files = {}
    for path in tracked_files(root):
        try:
            files[path] = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
    for change in changes:
        pin = data["pins"][change["name"]]
        for path, text in files.items():
            files[path] = rewrite(text, pin, change["set"], today)
        pin.update(change["set"])
    for path, text in files.items():
        if text != path.read_text(encoding="utf-8"):
            path.write_text(text, encoding="utf-8")
    (root / PINS_PATH.relative_to(ROOT)).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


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
    lines.append(f"{total - len(applied) - len(waiting)} of {total} pins are current.")
    return "\n".join(lines) + "\n"


def main(argv=None, lookups=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="rewrite the pins that are safe to update")
    parser.add_argument("--accept", nargs="+", default=[], metavar="NAME",
                        help="also apply these pins, after a person reviewed them")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    parser.add_argument("--outputs", help="append applied=, review= and review_key= lines to this file")
    args = parser.parse_args(argv)

    try:
        pins_file = root / PINS_PATH.relative_to(ROOT)
        data = json.loads(pins_file.read_text(encoding="utf-8"))
        if data.get("schema") != 1 or not isinstance(data.get("pins"), dict):
            raise PinError(f"unsupported pins file {pins_file}")
        unknown = sorted(set(args.accept) - set(data["pins"]))
        if unknown:
            raise PinError(f"--accept names no pin: {', '.join(unknown)}")
        changes = plan(data["pins"], lookups or Lookups())
        for change in changes:
            if change["name"] in args.accept:
                change["auto"] = True
        applied = [c for c in changes if c["auto"]]
        waiting = [c for c in changes if not c["auto"]]
        if args.apply and applied:
            apply(applied, data, root, datetime.datetime.now(datetime.timezone.utc).date().isoformat())
    except (PinError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    summary = summarize(applied, waiting, len(data["pins"]), args.apply)
    print(summary, end="")
    if args.summary:
        Path(args.summary).write_text(summary, encoding="utf-8")
    if args.outputs:
        key = ",".join(sorted(f"{c['name']}@{c['new']}" for c in waiting))
        with open(args.outputs, "a", encoding="utf-8") as handle:
            handle.write(f"applied={'true' if args.apply and applied else 'false'}\n"
                         f"review={'true' if waiting else 'false'}\nreview_key={key}\n")
    return 2 if changes else 0


if __name__ == "__main__":
    sys.exit(main())
