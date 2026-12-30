"use strict";

/* The dashboard. Rules it keeps:
   - Everything from the server is put on the page with text nodes, never as markup.
   - Links only ever point inside this page ("#/..."); el() refuses any other address.
   - The session key lives in this tab's sessionStorage and is sent in a header. */

(() => {
  const KEY = "asec-key";
  const main = document.getElementById("main");
  const nav = document.getElementById("nav");
  const live = document.getElementById("live");
  const foot = document.getElementById("foot");
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const STATUS_GLYPH = {
    lead: "open", confirmed: "open", reopened: "open", fixed: "closed", verified: "good",
    "false-positive": "closed", accepted: "closed",
  };
  const RUN_GLYPH = {
    completed: "good", incomplete: "warn", failed: "bad", stopped: "warn", refused: "bad", blocked: "warn",
    "not-applicable": "none",
  };
  const COVERAGE = {
    "checked-in-part": ["part", "Checked in part"], attempted: ["warn", "Started, not completed"],
    "not-run": ["closed", "Not run"], "needs-a-person": ["none", "Needs a person"],
  };
  const LAYERS = { network: "Network", application: "Web and services", dns: "DNS", code: "Code and repositories" };
  let timer = null;
  let generation = 0;

  // -- building the page -----------------------------------------------------

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === "class") node.className = value;
      else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
      else if (name === "href") {
        if (typeof value !== "string" || !value.startsWith("#/")) throw new Error("links stay inside the dashboard");
        node.setAttribute("href", value);
      } else if (value === true) node.setAttribute(name, "");
      else node.setAttribute(name, String(value));
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function fill(node, ...children) {
    node.replaceChildren(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false)
      .map((child) => (child instanceof Node ? child : document.createTextNode(String(child)))));
    return node;
  }

  const link = (parts, text, attrs) => el("a", { href: "#/" + parts.map(encodeURIComponent).join("/"), ...attrs }, text);
  const glyph = (name) => el("span", { class: "glyph g-" + name, "aria-hidden": "true" });
  const chip = (name, text) => el("span", { class: "chip" }, glyph(name), text);
  const code = (text) => el("code", null, text);
  const mono = (text) => el("span", { class: "mono" }, text);
  const when = (iso) => (iso ? String(iso).replace("T", " ").replace("Z", " UTC") : "-");
  const stamp = (iso) => el("span", { class: "nowrap" }, iso ? String(iso).slice(0, 16).replace("T", " ") + " UTC" : "-");
  const plural = (count, noun, many) => `${count} ${count === 1 ? noun : many || noun + "s"}`;
  const number = (value) => (typeof value === "number" ? value.toLocaleString("en-US") : "-");

  function tile(label, value, mark, hint) {
    return el("div", { class: "tile" },
      el("div", { class: "label" }, mark ? glyph(mark) : null, label),
      el("div", { class: "value" }, String(value)),
      hint ? el("div", { class: "hint" }, hint) : null);
  }

  function callout(kind, title, ...body) {
    return el("div", { class: "callout " + (kind || ""), role: kind === "bad" ? "alert" : null },
      el("strong", null, title), body);
  }

  function table(caption, headers, rows, numeric, lead) {
    if (!rows.length) return el("div", { class: "table-wrap" }, el("p", { class: "empty" }, "Nothing to show."));
    const cell = (tag, value, index) => el(tag, {
      class: (numeric || []).includes(index) ? "num" : (lead && index === 0 && tag === "td" ? "lead-col" : null),
      scope: tag === "th" ? "col" : null,
    }, value);
    return el("div", { class: "table-wrap", "data-name": caption }, el("table", null,
      el("caption", { class: "visually-hidden" }, caption),
      el("thead", null, el("tr", null, headers.map((text, index) => cell("th", text, index)))),
      el("tbody", null, rows.map((row) => el("tr", null, row.map((value, index) => cell("td", value, index)))))));
  }

  function facts(pairs) {
    return el("dl", { class: "facts" }, pairs.filter((pair) => pair[1] !== null && pair[1] !== undefined && pair[1] !== "")
      .map(([name, value]) => [el("dt", null, name), el("dd", null, value)]));
  }

  function meter(part, whole, label) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "meter");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", label);
    svg.setAttribute("height", "8");
    const share = whole > 0 ? Math.max(0, Math.min(100, (100 * part) / whole)) : 0;
    for (const [name, width] of [["track", "100%"], ["fill", share.toFixed(2) + "%"]]) {
      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("class", name);
      rect.setAttribute("width", width);
      rect.setAttribute("height", "8");
      rect.setAttribute("rx", "4");
      svg.append(rect);
    }
    return svg;
  }

  function button(text, kind, onclick, attrs) {
    return el("button", { type: "button", class: "btn " + (kind || ""), onclick, ...attrs }, text);
  }

  function dialog(title, body, actions) {
    const box = el("dialog", { "aria-labelledby": "dialog-title" });
    const close = () => box.close();
    box.append(el("div", { class: "dialog-body" },
      el("h2", { id: "dialog-title" }, title), body(close),
      el("div", { class: "dialog-actions" }, actions(close))));
    box.addEventListener("close", () => box.remove());
    box.addEventListener("click", (event) => { if (event.target === box) box.close(); });
    document.body.append(box);
    box.showModal();
    return box;
  }

  function announce(text) {
    live.textContent = "";
    window.setTimeout(() => { live.textContent = text; }, 30);
  }

  // A table too wide for the screen scrolls sideways; make that reachable from the keyboard.
  function scrollable(root) {
    for (const wrap of root.querySelectorAll(".table-wrap[data-name]")) {
      if (wrap.scrollWidth > wrap.clientWidth) {
        wrap.tabIndex = 0;
        wrap.setAttribute("role", "region");
        wrap.setAttribute("aria-label", wrap.getAttribute("data-name") + " (scrolls sideways)");
      }
    }
  }

  function show(...nodes) {
    fill(main, el("div", { class: "stack-lg" }, nodes));
    scrollable(main);
  }

  function failure(error) {
    if (error && error.message === "locked") return;
    show(el("header", null, el("h1", null, "Something went wrong")),
      callout("bad", "The dashboard could not do that.", error && error.message ? error.message : String(error)));
  }

  // -- talking to the server -------------------------------------------------

  async function api(path, body) {
    const options = { headers: { Authorization: "Bearer " + (sessionStorage.getItem(KEY) || "") }, cache: "no-store" };
    if (body !== undefined) {
      options.method = "POST";
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch("/api/" + path, options);
    } catch (error) {
      throw new Error("The dashboard is not answering. If it was stopped, start it again with: asec gui");
    }
    let data = null;
    try { data = await response.json(); } catch (error) { data = null; }
    if (response.status === 401) {
      sessionStorage.removeItem(KEY);
      locked();
      throw new Error("locked");
    }
    if (!response.ok) {
      const problem = new Error(data && data.error ? data.error : `The request failed (${response.status}).`);
      problem.data = data;
      throw problem;
    }
    return data;
  }

  function locked() {
    fill(nav);
    show(el("header", null, el("h1", null, "This page needs its key")),
      callout("warn", "Open the address that asec printed.",
        "The dashboard makes a new key each time it starts and prints an address that carries it. ",
        "Start it with the command below and open the address it shows."),
      el("pre", { class: "cmd" }, "asec gui"));
  }

  // -- navigation ------------------------------------------------------------

  function drawNav(state, current) {
    const items = [link([], "Engagements", { "aria-current": current === "home" ? "page" : null })];
    if (state.engagements.length) items.push(el("div", { class: "group" }, "Engagements"));
    for (const item of state.engagements) {
      items.push(link(["e", item.id], item.name || item.id, { "aria-current": current === "e:" + item.id ? "page" : null }));
    }
    items.push(el("div", { class: "group" }, "Toolkit"),
      link(["tools"], "Tools and profiles", { "aria-current": current === "tools" ? "page" : null }));
    fill(nav, ...items);
    foot.textContent = `asec ${state.toolkit} · ${state.workspace}`;
  }

  async function route() {
    window.clearTimeout(timer);
    document.querySelectorAll("dialog[open]").forEach((box) => box.close());
    // Whether the keyboard focus is in a part of the page that is about to be drawn again.
    const within = main.contains(document.activeElement) || nav.contains(document.activeElement);
    const mine = ++generation;
    const key = /^#key=([A-Za-z0-9_-]{20,})$/.exec(location.hash);
    if (key) {
      sessionStorage.setItem(KEY, key[1]);
      history.replaceState(null, "", "#/");
    }
    if (!sessionStorage.getItem(KEY)) return locked();
    let parts;
    try {
      parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
    } catch (error) {
      parts = [];
    }
    try {
      const state = await api("state");
      if (mine !== generation) return;
      if (parts[0] === "e" && parts[1]) {
        drawNav(state, "e:" + parts[1]);
        await engagementView(parts[1], parts[2] || "summary", mine);
      } else if (parts[0] === "tools") {
        drawNav(state, "tools");
        await toolsView(mine);
      } else {
        drawNav(state, "home");
        homeView(state);
      }
      const heading = main.querySelector("h1");
      if (heading) announce(heading.textContent);
      if (within && (document.activeElement === document.body || document.activeElement === null)) {
        (main.querySelector('.tabs a[aria-current="page"]') || main).focus({ preventScroll: true });
      }
    } catch (error) {
      if (mine === generation) failure(error);
    }
  }

  // -- engagements -----------------------------------------------------------

  function severityChips(open) {
    const chips = SEVERITIES.filter((name) => open[name]).map((name) => chip(name, `${open[name]} ${name}`));
    return chips.length ? el("span", { class: "row" }, chips) : el("span", { class: "muted" }, "none open");
  }

  function homeView(state) {
    const rows = state.engagements.map((item) => {
      if (item.problems) {
        return [link(["e", item.id], item.id), "-", chip("bad", "needs fixing"), "-",
          el("span", { class: "muted" }, item.problems[0] || "the engagement file has problems"), "-"];
      }
      return [
        el("span", null, link(["e", item.id], item.name), el("span", { class: "sub mono" }, item.id)),
        item.kind,
        el("span", { class: "row" }, chip(item.status === "active" ? "good" : "closed", item.status),
          item.stopped ? chip("bad", "STOP in place") : null),
        `${item.valid_from} to ${item.valid_until}`,
        severityChips(item.open),
        item.last_run ? el("span", null, chip(RUN_GLYPH[item.last_run.status] || "none", item.last_run.status),
          el("span", { class: "sub" }, item.last_run.profile, ", ", stamp(item.last_run.finished))) : "no runs yet",
      ];
    });
    show(
      el("header", null, el("h1", null, "Engagements"),
        el("p", { class: "muted" }, "Each engagement holds one written permission to test: who gave it, what it covers and when.")),
      state.jobs.length ? callout("", plural(state.jobs.length, "run") + " in progress.",
        state.jobs.map((job) => el("div", null, link(["e", job.engagement, "run"], `${job.profile} against ${job.target}`)))) : null,
      state.engagements.length
        ? table("Engagements", ["Engagement", "Kind", "State", "Authorized", "Open findings", "Last run"], rows)
        : el("div", { class: "card stack" },
          el("h2", null, "No engagements yet"),
          el("p", null, "An engagement is created and activated from the command line, because it records who authorized the testing. Nothing can be run against a system that is not in an active engagement."),
          el("pre", { class: "cmd" }, 'asec engagement new my-first --kind internal --name "Our own systems"\nasec engagement validate my-first\nasec engagement activate my-first')),
      el("div", { class: "tiles" },
        tile("Engagements", state.engagements.length),
        tile("Tools ready on this machine", `${state.tools.ready} of ${state.tools.adopted}`, null, "See Tools and profiles")),
    );
  }

  function tabs(id, current, data) {
    const names = [["summary", "Summary"], ["run", "Run a check"], ["findings", `Findings (${data.counts.open} open)`],
      ["runs", `Runs (${data.counts.runs})`], ["scope", "Authorization and scope"], ["audit", "Audit log"]];
    return el("nav", { class: "tabs", "aria-label": "Engagement sections" },
      names.map(([name, text]) => link(["e", id, name], text, { "aria-current": name === current ? "page" : null })));
  }

  function stopDialog(id) {
    let reason;
    dialog("Stop all testing for this engagement?",
      () => [
        el("p", null, "This writes a STOP file. Any run in progress is stopped, and nothing more runs for this engagement until someone removes the file from the command line with a reason."),
        el("div", { class: "field" }, el("label", { for: "stop-reason" }, "Reason (kept in the audit log)"),
          reason = el("input", { type: "text", id: "stop-reason", maxlength: "300", autocomplete: "off" })),
      ],
      (close) => [button("Cancel", "", close), button("Stop all testing", "danger", async () => {
        try {
          await api(`engagements/${encodeURIComponent(id)}/stop`, { reason: reason.value });
          close();
          route();
        } catch (error) { close(); failure(error); }
      })]);
  }

  async function engagementView(id, tab, mine) {
    const data = await api("engagements/" + encodeURIComponent(id));
    if (mine !== generation) return;
    if (data.invalid) {
      show(el("header", null, el("div", { class: "crumbs" }, link([], "Engagements")), el("h1", null, id)),
        callout("bad", "The engagement file has problems, so nothing can run.",
          el("ul", null, data.invalid.map((problem) => el("li", null, problem)))),
        el("pre", { class: "cmd" }, `asec engagement validate ${id}`));
      return;
    }
    const engagement = data.engagement;
    const warnings = [];
    if (data.stopped.length) {
      warnings.push(callout("bad", "A STOP file is in place. Nothing runs for this engagement.",
        "Remove it from the command line once it is safe to go on:",
        el("pre", { class: "cmd" }, `asec resume ${id} --reason "why it is safe to go on"`)));
    }
    if (!data.audit.ok) {
      warnings.push(callout("bad", "The audit log is damaged.", data.audit.problems.join("; "),
        ". Runs are refused until that is explained."));
    } else if (data.activation_problem) {
      warnings.push(callout("warn", "This engagement is not active.", data.activation_problem + "."));
    }
    if (data.authorization_problem) warnings.push(callout("warn", "Authorization document", data.authorization_problem + "."));
    const header = el("header", { class: "stack" },
      el("div", null, el("div", { class: "crumbs" }, link([], "Engagements"), " / ", mono(id)),
        el("div", { class: "row between" },
          el("div", { class: "title-row" }, el("h1", null, engagement.name),
            chip(engagement.status === "active" ? "good" : "closed", engagement.status), chip("none", engagement.kind)),
          data.stopped.length ? null : button("Emergency stop", "danger", () => stopDialog(id))),
        el("p", { class: "muted" }, `Authorized ${engagement.authorization.valid_from} to ${engagement.authorization.valid_until} (${engagement.timezone}).`)),
      warnings, tabs(id, tab, data));
    const views = { summary: summaryTab, run: runTab, findings: findingsTab, runs: runsTab, scope: scopeTab, audit: auditTab };
    const body = await (views[tab] || summaryTab)(id, data, mine);
    if (mine !== generation) return;
    show(header, body);
  }

  function summaryTab(id, data) {
    const counts = data.counts;
    const states = {};
    for (const row of data.coverage) states[row.state] = (states[row.state] || 0) + 1;
    const checked = states["checked-in-part"] || 0;
    const coverageRows = data.coverage.map((row) => {
      let what;
      if (row.completed.length) {
        what = [...new Set(row.completed.map((entry) => entry.profile))].map((name) => [code(name), " "]);
      } else if (row.not_completed.length) {
        what = row.not_completed.map((entry) => [code(entry.profile), ` (${entry.status}) `]);
      } else if (row.profiles.length) {
        what = ["available: ", row.profiles.map((name) => [code(name), " "])];
      } else what = el("span", { class: "muted" }, "no tool here checks this");
      const [mark, text] = COVERAGE[row.state];
      return [row.domain, chip(mark, text), el("span", null, what), row.open_findings.length || "-"];
    });
    const message = el("p", { class: "muted", role: "status" });
    const write = async (format) => {
      message.textContent = "Writing the report…";
      try {
        const done = await api(`engagements/${encodeURIComponent(id)}/report`, { format });
        message.textContent = `Written to ${done.path}. It names systems and findings: keep it private.`;
      } catch (error) { message.textContent = error.message; }
    };
    return el("div", { class: "stack-lg" },
      el("section", { class: "stack" },
        el("div", { class: "hero" }, el("span", { class: "figure" }, counts.open),
          el("span", { class: "caption" }, `${counts.open === 1 ? "open finding" : "open findings"}; ${counts.by_status.lead} not yet confirmed by a person`)),
        el("div", { class: "tiles" }, SEVERITIES.map((name) => tile(name, counts.open_by_severity[name], name))),
        counts.runs_completed ? null : callout("warn", "No run has completed.", "So far this says nothing about the systems."),
        el("div", { class: "row" }, link(["e", id, "run"], "Run a check", { class: "btn primary" }),
          button("Write Markdown report", "", () => write("md")), button("Write HTML report", "", () => write("html"))),
        message),
      el("section", { class: "stack" },
        el("h2", null, "Coverage"),
        el("p", null, `Tools checked part of ${checked} of the ${data.coverage.length} coverage domains. No scan completes a domain: a clean result covers only what the profile that produced it checks.`),
        meter(checked, data.coverage.length, `${checked} of ${data.coverage.length} domains checked in part`),
        el("div", { class: "tiles" }, Object.entries(COVERAGE).map(([state, [mark, text]]) => tile(text, states[state] || 0, mark))),
        table("Coverage by domain", ["Domain", "State", "Profiles", "Open findings"], coverageRows, [3])),
      data.not_checked.length ? el("section", { class: "stack" },
        el("h2", null, "What the latest runs could not check"),
        el("ul", null, data.not_checked.map((item) => el("li", null, code(item.profile), " against ", mono(item.target), ": ", item.text)))) : null);
  }

  // -- running a check -------------------------------------------------------

  function decisionPanel(decision) {
    if (!decision.allowed) {
      return callout("bad", "Refused by the scope guard.", el("ul", null, decision.reasons.map((reason) => el("li", null, reason))),
        decision.notes.map((note) => el("p", { class: "small" }, "Note: " + note)));
    }
    return callout("good", "Allowed by the scope guard.",
      facts([
        ["Target", mono(decision.target)],
        ["Scope entry", `${decision.entry} (${decision.environment || "local directory"})`],
        ["Addresses", decision.addresses.length ? mono(decision.addresses.join(", ")) : null],
        ["Must skip", decision.exclude.length ? mono(decision.exclude.join(", ")) : null],
        ["Rate", decision.rate ? `${decision.rate} a second, at most ${number(decision.max_requests)} requests` : null],
        ["Time limit", decision.time_limit ? `${number(decision.time_limit)} seconds` : null],
      ]),
      decision.notes.map((note) => el("p", { class: "small" }, "Note: " + note)));
  }

  function resultPanel(id, job) {
    if (job.error) return callout("bad", "The run could not be made.", job.error);
    const result = job.result;
    const kind = result.status === "completed" ? "good" : (result.status === "failed" || result.status === "refused" ? "bad" : "warn");
    return callout(kind, `Run ${result.status}.`,
      result.detail ? el("p", null, result.detail) : null,
      result.decision && !result.decision.allowed ? el("ul", null, result.decision.reasons.map((reason) => el("li", null, reason))) : null,
      result.run ? el("p", null, `${plural(result.new.length, "new finding")}; ${result.again.length} seen again. `,
        link(["e", id, "findings"], "Open findings"), " · ", link(["e", id, "runs"], "Open runs")) : null,
      result.status === "completed" && result.run && !result.new.length && !result.again.length
        ? el("p", { class: "small" }, "No findings. This covers only what the profile checks.") : null,
      result.status === "blocked" ? el("p", { class: "small" }, "Nothing was run. A blocked run is not a pass.") : null,
      result.warnings.map((warning) => el("p", { class: "small" }, "Not checked: " + warning)),
      result.notes.map((note) => el("p", { class: "small" }, "Note: " + note)));
  }

  function runTab(id, data) {
    const profiles = data.profiles;
    const output = el("div", { class: "stack", role: "status" });
    const description = el("div", { class: "help" });
    const select = el("select", { id: "run-profile" }, Object.entries(LAYERS).map(([layer, label]) => {
      const options = profiles.filter((profile) => profile.layer === layer);
      return options.length ? el("optgroup", { label }, options.map((profile) =>
        el("option", { value: profile.id }, `${profile.title} (${profile.risk}${profile.ready ? "" : ", not installed"})`))) : null;
    }));
    const target = el("input", { type: "text", id: "run-target", list: "run-targets", autocomplete: "off", spellcheck: "false", maxlength: "2048" });
    const rate = el("input", { type: "number", id: "run-rate", min: "0.01", step: "any", inputmode: "decimal" });
    const rateField = el("div", { class: "field" }, el("label", { for: "run-rate" }, "Requests a second (optional)"), rate,
      el("div", { class: "help" }, `Never above what the engagement approved (${data.engagement.limits.requests_per_second} a second by default).`));
    const startButton = button("Start run", "primary", null, { disabled: true });
    const chosen = () => profiles.find((profile) => profile.id === select.value);
    const request = () => {
      const body = { profile: select.value, target: target.value.trim() };
      if (chosen().takes_rate && rate.value) body.rate = Number(rate.value);
      return body;
    };
    const reset = () => { startButton.disabled = true; fill(output); };
    const describe = () => {
      const profile = chosen();
      fill(description, el("p", null, profile.description),
        facts([["Risk class", `${profile.risk}: ${data.risks[profile.risk]}`], ["Sends", profile.requests],
          ["Takes", profile.target_kinds.join(", ")], ["Tool", [profile.tool_name, profile.pin].filter(Boolean).join(" ")],
          ["Shares data with", profile.external_services.length ? profile.external_services.join(", ") : null]]),
        profile.ready ? null : callout("warn", "This tool is not installed here.", "A run would be blocked. Install it with: ", code("asec tools install " + profile.tool)));
      rateField.hidden = !profile.takes_rate;
      reset();
    };
    select.addEventListener("change", describe);
    target.addEventListener("input", reset);
    rate.addEventListener("input", reset);

    async function follow(job) {
      const view = (current) => {
        if (current.finished) {
          fill(output, resultPanel(id, current));
          announce("The run has finished.");
          refreshTabs();
          return;
        }
        fill(output, callout("", `Running ${current.profile} against ${current.target}`,
          el("div", { class: "row" }, el("span", { class: "pulse", "aria-hidden": "true" }),
            el("span", null, current.state === "stopping" ? "Stopping…" : `Started ${when(current.started)}. This page can be left; the run goes on.`)),
          el("div", { class: "row" }, button("Stop this run", "danger", async () => {
            try { view(await api(`jobs/${current.id}/cancel`, {})); } catch (error) { failure(error); }
          }, { disabled: current.state === "stopping" }))));
        timer = window.setTimeout(async () => {
          try { view(await api("jobs/" + current.id)); } catch (error) { if (error.message !== "locked") fill(output, callout("bad", "Lost touch with the run.", error.message)); }
        }, 1500);
      };
      view(job);
    }

    async function refreshTabs() {
      try {
        const fresh = await api("engagements/" + encodeURIComponent(id));
        const bar = main.querySelector("nav.tabs");
        if (bar && !fresh.invalid) bar.replaceWith(tabs(id, "run", fresh));
      } catch (error) { /* the counts stay as they were; the next view reads them again */ }
    }

    async function start(acknowledged) {
      const body = request();
      if (acknowledged) body.acknowledged_risk = acknowledged;
      try {
        startButton.disabled = true;
        follow(await api(`engagements/${encodeURIComponent(id)}/runs`, body));
      } catch (error) {
        if (error.data && error.data.needs_acknowledgement) return confirmRisk(error.data.needs_acknowledgement);
        fill(output, callout("bad", "The run did not start.", error.message));
      }
    }

    function confirmRisk(risk) {
      let box;
      dialog(`Start a check in the ${risk} class?`,
        () => [
          el("p", null, `${chosen().title}: ${data.risks[risk]}.`),
          el("p", null, `Target: `, mono(target.value.trim())),
          el("label", { class: "check" }, box = el("input", { type: "checkbox" }),
            el("span", null, "The owner of this system allowed this class of testing, and I am within the agreed hours.")),
        ],
        (close) => [button("Cancel", "", close), button("Start run", "primary", () => {
          if (!box.checked) { box.focus(); return; }
          close();
          start(risk);
        })]);
    }

    startButton.addEventListener("click", () => {
      const risk = chosen().risk;
      if (risk === "active" || risk === "attack") confirmRisk(risk);
      else start(null);
    });
    const form = el("form", { class: "card stack", onsubmit: async (event) => {
      event.preventDefault();
      reset();
      if (!target.value.trim()) { target.focus(); return; }
      try {
        const decision = await api(`engagements/${encodeURIComponent(id)}/check`, request());
        fill(output, decisionPanel(decision));
        startButton.disabled = !decision.allowed;
        announce(decision.allowed ? "Allowed by the scope guard." : "Refused by the scope guard.");
      } catch (error) { fill(output, callout("bad", "The check could not be made.", error.message)); }
    } },
      el("h2", null, "Run a check"),
      el("div", { class: "field" }, el("label", { for: "run-profile" }, "Check"), select, description),
      el("div", { class: "field" }, el("label", { for: "run-target" }, "Target"), target,
        el("datalist", { id: "run-targets" }, data.engagement.scope.map((entry) => el("option", { value: entry.value }))),
        el("div", { class: "help" }, "A host, address, URL or directory that is inside this engagement's scope.")),
      rateField,
      el("div", { class: "row" }, el("button", { type: "submit", class: "btn" }, "Check against the scope"), startButton),
      el("p", { class: "small muted" }, "Each check and each run is written to the audit log. The scope guard decides again when the run starts."));
    describe();
    if (data.jobs.length) follow(data.jobs[0]);
    return el("div", { class: "stack" }, form, output);
  }

  // -- findings and runs -----------------------------------------------------

  function findingDialog(id, item, statuses) {
    let status;
    let note;
    const problem = el("p", { class: "small", role: "alert" });
    const detail = Object.entries(item.detail || {}).filter((pair) => pair[1] !== null && pair[1] !== "" && !(Array.isArray(pair[1]) && !pair[1].length))
      .map(([name, value]) => [name, Array.isArray(value) ? value.join("; ") : String(value)]);
    dialog(item.title,
      () => [
        el("div", { class: "row" }, chip(item.severity, item.severity), chip(STATUS_GLYPH[item.status], item.status), mono(item.id)),
        facts([["Where", item.location], ["Source", `${item.tool}, rule ${item.rule}, profile ${item.profile}`],
          ["Seen", `first ${when(item.first_seen)}, last ${when(item.last_seen)}, in ${plural(item.seen_count, "run")}`],
          ["No longer reported", item.absent_since ? `by run ${item.absent_since.run} on ${when(item.absent_since.at)}` : null],
          ["What the tool reported", item.description], ...detail,
          ["References", item.references && item.references.length ? el("span", null, item.references.map((ref) => el("div", { class: "mono" }, ref))) : null]]),
        item.history && item.history.length ? el("ul", { class: "small muted" }, item.history.map((change) =>
          el("li", null, `${when(change.at)}: ${change.by} changed ${change.from} to ${change.to}${change.note ? ". " + change.note : ""}`))) : null,
        el("div", { class: "field" }, el("label", { for: "finding-status" }, "Record a decision"),
          status = el("select", { id: "finding-status" }, ["confirmed", "fixed", "verified", "false-positive", "accepted"].map((name) =>
            el("option", { value: name }, `${name}: ${statuses[name]}`)))),
        el("div", { class: "field" }, el("label", { for: "finding-note" }, "Note (needed for false-positive and accepted)"),
          note = el("textarea", { id: "finding-note", maxlength: "1000" })),
        problem,
      ],
      (close) => [button("Close", "", close), button("Record decision", "primary", async () => {
        try {
          await api(`engagements/${encodeURIComponent(id)}/findings/${encodeURIComponent(item.id)}`, { status: status.value, note: note.value });
          close();
          route();
        } catch (error) { problem.textContent = error.message; }
      })]);
  }

  function findingsTab(id, data) {
    const holder = el("div");
    const all = el("input", { type: "checkbox", id: "show-closed" });
    const draw = () => {
      const shown = data.findings.filter((item) => all.checked || ["lead", "confirmed", "reopened", "fixed"].includes(item.status));
      fill(holder, table("Findings", ["Severity", "Status", "Finding", "Where", "Last seen", ""],
        shown.map((item) => [chip(item.severity, item.severity), chip(STATUS_GLYPH[item.status], item.status),
          el("span", null, item.title, el("span", { class: "sub mono" }, item.id)), el("span", { class: "wrap-any" }, item.location), stamp(item.last_seen),
          button("Open", "small", () => findingDialog(id, item, data.statuses), { "aria-label": "Open " + item.id })])));
    };
    all.addEventListener("change", () => { draw(); scrollable(holder); });
    draw();
    return el("div", { class: "stack" },
      el("div", { class: "row between" }, el("h2", null, "Findings"),
        el("label", { class: "check" }, all, el("span", null, "Show verified, accepted and false positives"))),
      el("p", { class: "muted" }, "A tool reports leads. A lead becomes anything else only when a person says so, and every change is kept."),
      holder);
  }

  async function runDialog(id, runId) {
    let record;
    try { record = await api(`engagements/${encodeURIComponent(id)}/runs/${encodeURIComponent(runId)}`); } catch (error) { return failure(error); }
    dialog("Run " + record.id,
      () => [
        el("div", { class: "row" }, chip(RUN_GLYPH[record.status] || "none", record.status), chip("none", record.risk)),
        facts([["Profile", [record.profile, "with", record.tool, record.pin].filter(Boolean).join(" ")], ["Target", mono(record.target)],
          ["Scope entry", `${record.entry} (${record.environment || "local directory"})`],
          ["Commit", record.source && typeof record.source.commit === "string"
            ? mono(record.source.commit + (typeof record.source.ref === "string" ? ` (${record.source.ref})` : " (no branch checked out)")) : null],
          ["When", `${when(record.started)} to ${when(record.finished)}`], ["By", record.actor], ["Detail", record.detail],
          ["Findings", `${record.findings.new.length} new, ${record.findings.again.length} seen again`],
          ["Evidence", `${plural(record.evidence.length, "file")} in ${record.evidence_dir}`]]),
        record.warnings.length ? el("div", null, el("h3", null, "Not checked"), el("ul", null, record.warnings.map((text) => el("li", null, text)))) : null,
        (record.notes || []).length ? el("div", null, el("h3", null, "Notes"), el("ul", null, record.notes.map((text) => el("li", null, text)))) : null,
        record.invocations.length ? el("div", null, el("h3", null, "Commands"),
          record.invocations.map((item) => el("pre", { class: "cmd" }, `${item.argv.length ? item.argv.join(" ") : "(not started)"}\nexit code ${item.exit_code === null ? "none" : item.exit_code}${item.ended ? ", ended: " + item.ended : ""}`))) : null,
      ],
      (close) => [button("Close", "primary", close)]);
  }

  function runsTab(id, data) {
    return el("div", { class: "stack" }, el("h2", null, "Runs"),
      table("Runs", ["Result", "Profile", "Target", "Finished", "Findings", "Not checked", ""],
        data.runs.map((run) => [chip(RUN_GLYPH[run.status] || "none", run.status), code(run.profile), el("span", { class: "mono wrap-any" }, run.target), stamp(run.finished),
          run.findings, run.warnings.length || "-", button("Open", "small", () => runDialog(id, run.id), { "aria-label": "Open run " + run.id })]), [4, 5]));
  }

  function scopeTab(id, data) {
    const engagement = data.engagement;
    const authorization = engagement.authorization;
    return el("div", { class: "stack-lg" },
      callout("", "Scope is changed on purpose, from the command line.",
        "Edit the engagement file, then validate and activate it again. The dashboard cannot widen what may be tested.",
        el("pre", { class: "cmd" }, `asec engagement validate ${id}\nasec engagement activate ${id}`)),
      el("section", { class: "stack" }, el("h2", null, "Authorization"),
        facts([["Authorized by", authorization.authorized_by], ["Reference", authorization.reference], ["Signed", authorization.signed_on],
          ["Valid", `${authorization.valid_from} until ${authorization.valid_until} (${engagement.timezone})`],
          ["Hours", engagement.windows.length ? engagement.windows.map((window) => `${(window.days || []).join(", ")} ${window.start} to ${window.end}`).join("; ") : "any time inside the dates"],
          ["Limits", `${engagement.limits.requests_per_second} requests a second, ${number(engagement.limits.max_requests_per_run)} a run, ${engagement.limits.concurrency} at a time`],
          ["Outside services approved", engagement.external_services.length ? engagement.external_services.join(", ") : "none"]])),
      el("section", { class: "stack" }, el("h2", null, "In scope"),
        table("Scope", ["Entry", "Type", "Value", "Environment", "Highest risk class", "Completed checks"],
          engagement.scope.map((entry) => [entry.id, entry.type, mono(entry.value), entry.environment || "-", entry.max_risk || "passive",
            entry.completed.length ? el("span", null, entry.completed.map((name) => [code(name), " "])) : el("span", { class: "muted" }, "none yet")]))),
      engagement.exclusions.length ? el("section", { class: "stack" }, el("h2", null, "Excluded from testing"),
        table("Exclusions", ["Type", "Value", "Reason"], engagement.exclusions.map((item) => [item.type, mono(item.value), item.reason]))) : null,
      engagement.contacts.length ? el("section", { class: "stack" }, el("h2", null, "Contacts"),
        table("Contacts", ["Role", "Name", "Phone", "Email"], engagement.contacts.map((item) => [item.role || "-", item.name || "-", item.phone || "-", item.email || "-"]))) : null,
      engagement.third_parties.length ? el("section", { class: "stack" }, el("h2", null, "Third parties"),
        table("Third parties", ["Name", "Role", "Permission"], engagement.third_parties.map((item) => [item.name || "-", item.role || "-", item.permission || "-"]))) : null);
  }

  async function auditTab(id) {
    const log = await api(`engagements/${encodeURIComponent(id)}/audit`);
    const brief = (value) => { const text = JSON.stringify(value); return text.length > 220 ? text.slice(0, 219) + "…" : text; };
    return el("div", { class: "stack" }, el("h2", null, "Audit log"),
      log.ok ? callout("good", "The audit log is intact.", `${plural(log.count, "entry", "entries")}; the hash chain was verified just now. The newest ${Math.min(log.count, log.entries.length)} are shown.`)
        : callout("bad", "The audit log is damaged.", log.problems.join("; ")),
      table("Audit log", ["#", "When", "Who", "Event", "Detail"],
        log.entries.map((entry) => [entry.seq, stamp(entry.at), entry.actor, code(entry.event), el("span", { class: "mono small wrap-any" }, brief(entry.data))]), [0]));
  }

  // -- tools -----------------------------------------------------------------

  async function toolsView(mine) {
    const data = await api("tools");
    if (mine !== generation) return;
    const mark = (state) => (state === "ready" ? "good" : state === "needs install" ? "warn" : "none");
    show(
      el("header", null, el("h1", null, "Tools and profiles"),
        el("p", { class: "muted" }, "Every tool is pinned to an exact version and checked before it runs. Tools are installed and tested from the command line.")),
      el("pre", { class: "cmd" }, "asec tools install        # install the pinned tools\nasec tools check          # prove each one still detects what it should\nasec tools outdated       # ask upstream for newer releases; changes nothing"),
      el("section", { class: "stack" }, el("h2", null, "Tools"),
        el("p", { class: "small muted" }, "Tools directory: ", mono(data.prefix)),
        table("Tools", ["Tool", "On this machine", "Pin", "Licence", "Connects to", "Reviewed"],
          data.tools.map((tool) => [el("span", null, tool.name, el("span", { class: "sub" }, tool.purpose)), chip(mark(tool.state), tool.state),
            mono(tool.pin || "-"), tool.licence, tool.network, el("span", { class: "nowrap" }, tool.reviewed || "-")]), null, true)),
      el("section", { class: "stack" }, el("h2", null, "Risk classes"),
        facts(Object.entries(data.risks))),
      el("section", { class: "stack" }, el("h2", null, "Profiles"),
        table("Profiles", ["Profile", "Risk", "Takes", "Tool", "Sends"],
          data.profiles.map((profile) => [el("span", null, profile.title, el("span", { class: "sub mono" }, profile.id)), profile.risk,
            profile.target_kinds.join(", "), profile.tool_name, profile.requests]), null, true)));
  }

  document.getElementById("skip").addEventListener("click", (event) => {
    event.preventDefault();
    main.focus();
  });
  window.addEventListener("hashchange", route);
  route();
})();
