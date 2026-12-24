"""The tool catalogue as Markdown. references/TOOLS.md is exactly what this module writes.

The registry is the one place a pin, a licence or a profile is stated. This
turns it into a page people can read, so that no document has to repeat a pin
and drift away from it. A test fails when the page and the registry disagree.
"""

from dataclasses import dataclass

from . import engagement as engagement_module

FILE = "references/TOOLS.md"
RUNS_IN = {
    "session": "on the machine where `asec` runs",
    "github-actions": "in GitHub Actions, in the repository that owns the site",
    "owner-vm": "on a dedicated machine the owner runs",
}


def _cell(text):
    return " ".join(str(text).replace("|", "\\|").split())


def _table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines += ["| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows]
    return lines


def requests_text(profile):
    """What a profile sends to its target, in one line."""
    requests = profile.requests
    if requests["mode"] == "rate":
        text = f"{requests['default_rate']:g} a second unless another rate is asked for"
        if "estimate" in requests:
            text += f"; about {requests['estimate']:,} requests to a host"
        if "per_host" in requests:
            text += f"; up to {requests['per_host']:,} probes for each address"
        if requests.get("counts"):
            text += "; counts each connection against the budget and stops when it is used up"
        return text
    if requests["mode"] == "estimate":
        each = " to each address" if profile.per_address else ""
        return (f"about {requests['estimate']:,}{each}, at up to {requests['peak_rate']:g} a second; "
                "its speed cannot be set")
    return "none to the target"


@dataclass(frozen=True)
class Needs:
    """What an engagement must allow before the scope guard lets a profile run."""
    for_a_name: tuple           # the types of scope entry that can cover a target given as a name
    for_an_address: tuple       # ... and one given as an address
    for_a_directory: bool
    risk: str | None            # the lowest "highest risk class" that will do; None for a directory
    rate: float | None          # the lowest requests_per_second that will do; None when any will
    budget: int | None          # the lowest max_requests_per_run; None when any will
    each_address: bool          # whether that budget is needed once for every address
    stops_at_budget: bool       # the run stops when the budget is used, and is then incomplete
    services: tuple             # outside services the engagement has to approve


def needs(profile):
    requests = profile.requests
    kinds = profile.target_kinds
    if profile.layer == "network":
        name, address = ("cidr",), ("cidr",)
    elif profile.layer == "application":
        name = ("url", "host") if "url" in kinds else ("host",)
        address = ("cidr",)
    else:
        name, address = (("host",) if profile.layer == "dns" else ()), ()
    per_host = requests.get("per_host")
    return Needs(
        for_a_name=name, for_an_address=address, for_a_directory=profile.layer == "code",
        risk=None if profile.layer == "code" else profile.risk,
        rate=requests.get("peak_rate"),
        budget=requests.get("estimate", per_host),
        each_address=profile.per_address or per_host is not None,
        stops_at_budget=bool(requests.get("counts")),
        services=tuple(profile.external_services))


def _needs_row(profile):
    need = needs(profile)
    if need.for_a_directory:
        scope = "`path`"
    elif profile.layer == "network":
        scope = "`cidr` covering every address, also when the target is given as a name"
    elif profile.layer == "dns":
        scope = "`host`"
    else:
        scope = " or ".join(f"`{kind}`" for kind in need.for_a_name) + " for a name; `cidr` for an address"
    if profile.requests["mode"] == "none":
        rate = budget = "none"
    else:
        rate = "any" if need.rate is None else f"{need.rate:g}"
        if need.budget is not None:
            budget = f"{need.budget:,}" + (" for each address" if need.each_address else "")
        elif need.stops_at_budget:
            budget = "any; the run stops when the budget is used and is recorded as incomplete"
        else:
            budget = "any"
    risk = "passive (a directory takes no other class)" if need.risk is None else need.risk
    also = ", ".join(f"`{service}` listed under `external_services`" for service in need.services)
    return (f"`{profile.id}`", scope, risk, rate, budget, also or "-")


def _pin(tool):
    install = tool.install
    if install["method"] == "bundled":
        return "part of this toolkit"
    text = tool.pin
    if "commit" in install:
        text = f"{install['tag']}, commit `{install['commit']}`"
    if install["method"] == "go-install":
        text = f"{install['version']} (Go module `{install['module']}`)"
    if install["method"] == "pip":
        text = f"{install['version']} (every package hash-pinned in `{install['requirements']}`)"
    image = install.get("image")
    if image:
        text += f"; image `{image['name']}@{image['digest']}`"
    return text


def coverage(tools, domains):
    """Each coverage domain with the profiles that inform part of it, in catalogue order."""
    return [(domain, [profile.id for profile in tools.profiles.values() if domain in profile.coverage_domains])
            for domain in domains]


def _coverage_section(tools, domains):
    rows = coverage(tools, domains)
    informed = sum(1 for _, profiles in rows if profiles)
    return [
        "## What the profiles cover, and what they do not",
        "",
        f"The coverage catalogue ([COVERAGE.md](COVERAGE.md)) has {len(rows)} domains. The profiles above",
        f"inform part of {informed} of them. No profile completes a domain: a clean run says only that the",
        "things that profile looks for were not found.",
        "",
        f"The other {len(rows) - informed} have no profile. The ZAP workflows and PentAGI, which `asec` does "
        "not run,",
        "reach into some of them on a staging copy ([DYNAMIC-TESTING.md](DYNAMIC-TESTING.md)). The rest",
        "need the review that a person, or an assistant following the skill, does by hand.",
        "",
        *_table(("Domain", "Profiles that inform part of it"),
                [(domain, ", ".join(f"`{profile}`" for profile in profiles) or "no profile")
                 for domain, profiles in rows]),
        "",
    ]


def markdown(tools, domains=None):
    if domains is None:
        from . import report                        # imported here: report pulls in the runner
        domains = report.domain_names()
    adopted = [tool for tool in tools.tools.values() if tool.status == "adopted"]
    candidates = [tool for tool in tools.tools.values() if tool.status != "adopted"]
    lines = [
        "# Tools and profiles",
        "",
        "This page is generated from `tools/registry.json` by `scripts/asec tools doc --write`.",
        "Do not edit it by hand: change the registry as [TOOL-INTAKE.md](TOOL-INTAKE.md) describes and",
        "regenerate it. A test fails when the two disagree.",
        "",
        "## Adopted tools",
        "",
        "Only these can be used. Each has a licence that was read, a version that cannot move, a",
        "statement of what it connects to, and, where `asec` runs it, a detector check that proves",
        "on a known-bad and a known-good target that it still works.",
        "",
        *_table(("Tool", "Pin", "Licence", "Runs", "Last reviewed"),
                [(f"{tool.name} (`{tool.id}`)", _pin(tool), tool.licence["spdx"], RUNS_IN[tool.runs_in],
                  tool.reviewed) for tool in adopted]),
        "",
        "## What each tool is for and what it connects to",
        "",
        "The network statements are what was observed or read on the review date. `asec` does not",
        "confine a tool's network access: it controls the command line and the environment, and the",
        "detector checks and traces show what the tool did with them.",
        "",
    ]
    for tool in adopted:
        lines += [f"### {tool.name} (`{tool.id}`)", "", tool.purpose, "", f"- Network: {tool.network}"]
        if tool.licence.get("notes"):
            lines.append(f"- Licence: {tool.licence['notes']}")
        if tool.notes:
            lines.append(f"- {tool.notes}")
        lines += [f"- Source: <{tool.homepage}>", ""]
    lines += [
        "## Risk classes",
        "",
        "An engagement sets the highest class allowed for each scope entry. The scope guard refuses a",
        "profile above it.",
        "",
        *_table(("Class", "Meaning"), [(f"`{risk}`", engagement_module.RISK_MEANING[risk])
                                       for risk in engagement_module.RISKS]),
        "",
        "## Profiles",
        "",
        "A profile is one fixed way of running one tool. Its command is in the registry; a person",
        "chooses the profile and the target, and the scope guard supplies everything else.",
        "",
        *_table(("Profile", "Risk", "Tool", "Takes", "What it does"),
                [(f"`{profile.id}`", profile.risk, tools.tools[profile.tool].name,
                  ", ".join(profile.target_kinds), profile.title) for profile in tools.profiles.values()]),
        "",
        "### What an engagement must allow",
        "",
        "The scope guard refuses a profile unless the engagement has a scope entry of the right type",
        "for the target, that entry allows the profile's risk class, and the limits that apply are at",
        "least these. A new engagement starts at 1 request a second and 100 requests a run, which",
        "allows only the profiles that need no more.",
        "",
        *_table(("Profile", "Scope entry", "Highest risk class at least", "`requests_per_second` at least",
                 "`max_requests_per_run` at least", "Also"),
                [_needs_row(profile) for profile in tools.profiles.values()]),
        "",
    ]
    for profile in tools.profiles.values():
        lines += [f"### `{profile.id}`: {profile.title}", "", profile.description, "",
                  f"- Requests: {requests_text(profile)}."]
        if profile.external_services:
            lines.append(f"- Sends data to {', '.join(profile.external_services)}. "
                         "The engagement must list that service as approved.")
        if profile.default_port:
            lines.append(f"- Port {profile.default_port} unless the target names another.")
        for name, text in profile.options.items():
            lines.append(f"- Option `{name}`: {text}")
        if profile.own_settings:
            lines.append("- Warns when the scanned directory holds its own settings for the tool ("
                         + ", ".join(f"`{name}`" for name in profile.own_settings)
                         + "), because they can hide findings.")
        if profile.notes:
            lines.append(f"- {profile.notes}")
        lines += [f"- Coverage domains: {', '.join(profile.coverage_domains)}.", ""]
    lines += _coverage_section(tools, domains)
    lines += [
        "## Candidates",
        "",
        "Noticed, not adopted. A candidate has no profile, so `asec` cannot run it. Each needs the",
        "steps in [TOOL-INTAKE.md](TOOL-INTAKE.md) before it can be used.",
        "",
        *_table(("Tool", "What it would add", "What is known about its network use"),
                [(f"[{tool.name}]({tool.homepage}) (`{tool.id}`)", tool.purpose, tool.network)
                 for tool in candidates]),
    ]
    return "\n".join(lines) + "\n"
