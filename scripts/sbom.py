#!/usr/bin/env python3
"""Write and search component inventories (CycloneDX SBOMs).

  sbom.py generate <folder or package-lock.json> [-o FILE]
      Write a CycloneDX 1.6 JSON inventory of every package in an npm
      package-lock.json (lockfile version 2 or 3). The output depends only on
      the lockfile, so it changes only when the lockfile changes.

  sbom.py find <name>[@version] <SBOM file or folder>...
      Report which inventories contain a package, for example one just
      reported as malicious. Folders are searched for *.cdx.json files.

Only npm lockfiles are read. Other lockfiles, vendored code, container images
and system packages are not covered; record them as coverage gaps. Nothing is
executed or sent anywhere.

Exit codes for generate: 0 written; 2 error.
Exit codes for find: 0 not present in any inventory; 1 present; 2 error
(an unreadable or non-CycloneDX file is an error, never "not present").
"""

import argparse
import base64
import binascii
import contextlib
import hashlib
import json
import sys
import uuid
from pathlib import Path
from urllib.parse import quote

NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")
OTHER_LOCKFILES = ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "requirements.txt", "poetry.lock",
                   "uv.lock", "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock")
HASH_NAMES = {"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}
REGISTRY = "https://registry.npmjs.org/"


class SbomError(Exception):
    pass


def split_name(full):
    """Return (group, name) for an npm package name such as @scope/pkg."""
    if full.startswith("@") and "/" in full:
        group, name = full.split("/", 1)
        return group, name
    return None, full


def purl(full, version):
    group, name = split_name(full)
    path = f"{quote(group, safe='')}/{quote(name, safe='')}" if group else quote(name, safe="")
    return f"pkg:npm/{path}@{quote(version, safe='')}"


def hashes(integrity):
    out = []
    for part in (integrity or "").split():
        algorithm, _, encoded = part.partition("-")
        if algorithm in HASH_NAMES:
            with contextlib.suppress(binascii.Error, ValueError):  # a hash that is not base64 is left out
                out.append({"alg": HASH_NAMES[algorithm],
                            "content": base64.b64decode(encoded, validate=True).hex()})
    return out


def generate(lockfile):
    """Return a CycloneDX 1.6 document for an npm lockfile."""
    raw = lockfile.read_bytes()
    try:
        lock = json.loads(raw)
    except ValueError as exc:
        raise SbomError(f"{lockfile} is not valid JSON: {exc}") from None
    packages = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(packages, dict):
        raise SbomError(f"{lockfile} has no 'packages' section; lockfile version 2 or 3 is required")

    components = {}
    for path, meta in packages.items():
        if "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
            continue  # the project itself, a workspace folder or a link to one
        version = meta.get("version")
        if not isinstance(version, str):
            continue
        full = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
        ref = purl(full, version)
        scope = "excluded" if meta.get("dev") else "optional" if meta.get("optional") or meta.get("devOptional") \
            else "required"
        if ref in components:  # the same package installed at several paths
            order = ("required", "optional", "excluded")
            if order.index(scope) < order.index(components[ref]["scope"]):
                components[ref]["scope"] = scope
            continue
        group, name = split_name(full)
        component = {"type": "library", "bom-ref": ref}
        if group:
            component["group"] = group
        component.update({"name": name, "version": version, "scope": scope, "purl": ref})
        found = hashes(meta.get("integrity"))
        if found:
            component["hashes"] = found
        resolved = meta.get("resolved")
        if isinstance(resolved, str) and not resolved.startswith(REGISTRY):
            component["externalReferences"] = [{"type": "distribution", "url": resolved}]
        components[ref] = component

    digest = hashlib.sha256(raw).hexdigest()
    root = packages.get("") if isinstance(packages.get(""), dict) else {}
    subject = {"type": "application", "name": root.get("name") or lock.get("name") or lockfile.parent.resolve().name}
    if isinstance(root.get("version") or lock.get("version"), str):
        subject["version"] = root.get("version") or lock.get("version")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'sha256:' + digest)}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "adaptive-security sbom.py"}]},
            "component": subject,
            "properties": [
                {"name": "adaptive-security:lockfile", "value": lockfile.name},
                {"name": "adaptive-security:lockfile-sha256", "value": digest},
            ],
        },
        "components": [components[ref] for ref in sorted(components)],
    }


def find_lockfile(path):
    if path.is_file():
        return path, []
    if not path.is_dir():
        raise SbomError(f"{path} does not exist")
    others = [name for name in OTHER_LOCKFILES if (path / name).exists()]
    for name in NPM_LOCKFILES:
        if (path / name).is_file():
            return path / name, others
    detail = f"; found {', '.join(others)}, which this script does not read" if others else ""
    raise SbomError(f"no package-lock.json in {path}{detail}")


def full_name(component):
    group = component.get("group")
    return f"{group}/{component.get('name')}" if group else component.get("name")


def sbom_files(paths):
    for path in paths:
        if path.is_dir():
            yield from sorted(path.rglob("*.cdx.json"))
        else:
            yield path


def find(spec, paths):
    """Return (matches, files searched); a match is (file, name, version, scope)."""
    name, _, version = spec.rpartition("@") if "@" in spec[1:] else (spec, "", "")
    matches, searched = [], 0
    for file in sbom_files(paths):
        try:
            doc = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SbomError(f"{file} could not be read as JSON: {exc}") from None
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" \
                or not isinstance(doc.get("components"), list):
            raise SbomError(f"{file} is not a CycloneDX inventory with a components list")
        searched += 1
        for component in doc["components"]:
            if full_name(component) == name and version in ("", component.get("version")):
                matches.append((str(file), name, component.get("version"), component.get("scope", "required")))
    if not searched:
        raise SbomError("no inventory files were found to search")
    return matches, searched


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="write an inventory from an npm lockfile")
    gen.add_argument("path", help="project folder or package-lock.json")
    gen.add_argument("-o", "--output", help="file to write (default: standard output)")
    search = sub.add_parser("find", help="report which inventories contain a package")
    search.add_argument("package", help="name or name@version, e.g. debug@4.4.2")
    search.add_argument("paths", nargs="+", help="inventory files, or folders holding *.cdx.json files")
    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            lockfile, others = find_lockfile(Path(args.path))
            text = json.dumps(generate(lockfile), indent=2) + "\n"
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            count = text.count('"bom-ref"')
            print(f"{count} components from {lockfile}", file=sys.stderr)
            if others:
                print(f"not covered: {', '.join(others)}", file=sys.stderr)
            return 0
        matches, searched = find(args.package, [Path(p) for p in args.paths])
        for file, name, version, scope in matches:
            print(f"{file}: {name}@{version} ({scope})")
        print(f"{args.package}: in {len({m[0] for m in matches})} of {searched} inventories")
        return 1 if matches else 0
    except (SbomError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
