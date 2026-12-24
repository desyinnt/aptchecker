"use strict";

// No framework, no build step. Everything from a contract, a model or a report goes into the page as
// text (h() never takes HTML), so a hostile contract can't put markup here.

const TOKEN = document.querySelector('meta[name="aptchecker-token"]').content;
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const FINISHED = ["done", "failed", "cancelled", "interrupted"];
const MAX_FILES = 400;
const side = document.getElementById("side");
const main = document.getElementById("main");

const state = {
  env: null,
  jobs: [],
  draft: { files: [], active: 0, main: "" },
  opened: null, // a report file opened from disk: {name, report}
  view: 0, // goes up on every navigation, so late answers for an old view are dropped
};

const settings = Object.assign(
  { mode: "static", provider: "", model: "", auditors: 2, critic: true, effort: "high", budget: "500000",
    secondLook: false, builtin: true, slither: true, mythril: false },
  JSON.parse(localStorage.getItem("aptchecker.settings") || "{}"));

function saveSettings() {
  localStorage.setItem("aptchecker.settings", JSON.stringify(settings));
}

// ---- helpers

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "class") el.className = value;
    else if (key === "value") el.value = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  return fill(el, kids);
}

// replaceChildren(), but nested lists are fine and null means "nothing"
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat(Infinity).filter((kid) => kid !== null && kid !== undefined && kid !== false));
  return el;
}

async function api(path, body) {
  let response;
  try {
    response = await fetch(path, body === undefined ? {} : {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aptchecker-Token": TOKEN },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error(t("offline"));
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

let toastTimer;
function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("on"), 6000);
}

const number = (n) => n.toLocaleString("en");
const seconds = (s) => (s < 60 ? `${s.toFixed(s < 10 ? 1 : 0)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`);
const billable = (u) => u.input_tokens + u.cache_creation_input_tokens + u.output_tokens;

function when(timestamp) {
  const date = new Date(timestamp * 1000);
  const today = date.toDateString() === new Date().toDateString();
  return date.toLocaleString("en",
    today ? { hour: "2-digit", minute: "2-digit" } : { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function lineLabel(lines) {
  if (!lines.length) return "";
  const a = lines[0], b = lines[lines.length - 1];
  return a === b ? t("line", { a }) : t("lines", { a, b });
}

// ---- side bar

function renderSide() {
  const current = location.hash;
  const picker = h("input", { type: "file", accept: ".json", hidden: true, onchange: () => openReport(picker.files[0]) });
  fill(side, 
    h("a", { class: "brand", href: "#/new" }, "APTChecker", h("span", {}, state.env ? state.env.version : "")),
    h("a", { class: "button primary", href: "#/new" }, t("newAudit")),
    h("h2", {}, t("history")),
    h("nav", { "aria-label": t("history") },
      state.jobs.length ? null : h("p", { class: "muted" }, t("noHistory")),
      state.jobs.map((job) => {
        const href = `#/audit/${job.id}`;
        const worst = SEVERITIES.find((s) => job.counts[s]);
        const total = Object.values(job.counts).reduce((a, b) => a + b, 0);
        return h("a", { class: "job", href, "aria-current": href === current ? "page" : null },
          h("span", { class: "job-name" }, job.name),
          h("span", { class: "job-meta" }, when(job.created), " · ",
            job.status === "done" ? t("foundN", { n: total }) : t(job.status)),
          h("i", { class: `mark ${job.status === "done" ? worst || "clean" : job.status}` }));
      })),
    h("footer", {},
      h("button", { class: "link", onclick: () => picker.click() }, t("openReport")), picker,
      h("p", { class: "muted" }, t("local"))));
}

async function refreshJobs() {
  try {
    state.jobs = await api("api/audits");
  } catch (error) {
    toast(error.message);
  }
  renderSide();
}

async function openReport(file) {
  if (!file) return;
  try {
    const report = JSON.parse(await file.text());
    const complete = Array.isArray(report.ranked) && typeof report.contract === "string"
      && report.ranked.every((r) => SEVERITIES.includes(r.finding?.severity) && Array.isArray(r.finding.lines))
      && [report.errors, report.static_runs, report.traces].every(Array.isArray);
    if (!complete) throw new Error();
    state.opened = { name: report.contract.split(/[\\/]/).pop(), report };
  } catch {
    toast(t("badReport"));
    return;
  }
  if (location.hash === "#/file") route();
  else location.hash = "#/file";
}

// ---- new audit

const usable = (name) => /\.sol$/.test(name) || /(^|\/)(remappings\.txt|foundry\.toml)$/.test(name);

async function addFiles(list) {
  const picked = [...list].map((file) => {
    // a folder upload comes as "project/src/A.sol"; the project folder itself is of no use
    const path = file.webkitRelativePath ? file.webkitRelativePath.split("/").slice(1).join("/") : file.name;
    return { file, path };
  });
  const wanted = picked.filter(({ path }) => usable(path) && !/(^|\/)\./.test(path));
  if (wanted.length > MAX_FILES) return toast(t("tooMuch", { n: wanted.length }));
  const draft = state.draft;
  // the untouched empty file from "new audit" shouldn't stay around next to real ones
  if (wanted.length) draft.files = draft.files.filter((f) => f.content.trim());
  for (const { file, path } of wanted) {
    const content = await file.text();
    const old = draft.files.find((f) => f.name === path);
    if (old) old.content = content;
    else draft.files.push({ name: path, content });
  }
  pickMain();
  if (picked.length > wanted.length) toast(t("skipped", { n: picked.length - wanted.length }));
  if (location.hash === "#/new" || !location.hash) renderNew();
  else location.hash = "#/new";
}

function pickMain() {
  const draft = state.draft;
  const contracts = draft.files.filter((f) => f.name.endsWith(".sol"));
  if (!contracts.some((f) => f.name === draft.main)) {
    const own = contracts.find((f) => !/(^|\/)(lib|node_modules|test|tests|script)\//.test(f.name));
    draft.main = (own || contracts[0] || { name: "" }).name;
  }
  draft.active = Math.max(0, draft.files.findIndex((f) => f.name === draft.main));
}

function loadExample(example) {
  state.draft = { files: example.files.map((f) => ({ ...f })), active: 0, main: example.main };
  renderNew();
}

function renderNew() {
  const draft = state.draft;
  if (!draft.files.length) {
    draft.files.push({ name: "Contract.sol", content: "" });
    pickMain();
  }
  const file = draft.files[draft.active];
  const files = h("input", { type: "file", multiple: true, accept: ".sol,.txt,.toml", hidden: true,
    onchange: () => addFiles(files.files) });
  const folder = h("input", { type: "file", webkitdirectory: true, hidden: true, onchange: () => addFiles(folder.files) });

  const gutter = h("div", { class: "gutter", "aria-hidden": "true" });
  const editor = h("textarea", { spellcheck: "false", autocapitalize: "off", autocomplete: "off", wrap: "off",
    "aria-label": file.name, value: file.content,
    oninput: () => { file.content = editor.value; count(); },
    onscroll: () => { gutter.scrollTop = editor.scrollTop; } });
  const count = () => {
    const n = editor.value.split("\n").length;
    if (gutter.childElementCount !== n) fill(gutter, ...Array.from({ length: n }, (_, i) => h("div", {}, String(i + 1))));
  };
  count();

  const rename = h("input", { class: "filename", value: file.name, "aria-label": t("fileName"), spellcheck: "false",
    onchange: () => {
      if (draft.main === file.name) draft.main = rename.value.trim();
      file.name = rename.value.trim();
      renderNew();
    } });

  fill(main, h("div", { class: "new" },
    h("section", { class: "code-side" },
      h("header", {}, h("h1", {}, t("newAudit")), h("p", { class: "muted" }, t("dropHint"))),
      h("div", { class: "toolbar" },
        h("button", { class: "button", onclick: () => files.click() }, t("addFiles")), files,
        h("button", { class: "button", onclick: () => folder.click() }, t("addFolder")), folder,
        h("button", { class: "button", onclick: () => {
          let n = 1;
          while (draft.files.some((f) => f.name === `New${n}.sol`)) n++;
          draft.files.push({ name: `New${n}.sol`, content: "" });
          draft.active = draft.files.length - 1;
          renderNew();
        } }, t("newFile")),
        h("select", { "aria-label": t("example"), onchange: (event) => loadExample(EXAMPLES[event.target.value]) },
          h("option", { value: "", selected: true, disabled: true }, t("example")),
          EXAMPLES.map((example, i) => h("option", { value: i }, example.label)))),
      h("div", { class: "tabs" }, draft.files.map((f, i) =>
        h("div", { class: `tab${i === draft.active ? " on" : ""}` },
          h("button", { "aria-pressed": String(i === draft.active), onclick: () => { draft.active = i; renderNew(); } },
            f.name, f.name === draft.main && draft.files.length > 1 ? h("em", {}, t("audited")) : null),
          draft.files.length > 1 ? h("button", { class: "x", "aria-label": t("remove", { name: f.name }), onclick: () => {
            draft.files.splice(i, 1);
            pickMain();
            renderNew();
          } }, "×") : null))),
      h("div", { class: "filebar" }, rename,
        file.name !== draft.main && file.name.endsWith(".sol")
          ? h("button", { class: "link", onclick: () => { draft.main = file.name; renderNew(); } }, t("auditThis")) : null),
      h("div", { class: "editor" }, gutter, editor)),
    renderSettings()));
}

function renderSettings() {
  const env = state.env;
  const agents = settings.mode === "agents";
  if (!env.providers.some((p) => p.name === settings.provider)) settings.provider = env.default_provider;
  const provider = env.providers.find((p) => p.name === settings.provider);
  const set = (key, value, redraw) => {
    settings[key] = value;
    saveSettings();
    if (redraw) main.querySelector(".settings").replaceWith(renderSettings());
  };
  const field = (label, control, hint) => h("label", { class: "field" }, h("span", {}, label), control,
    hint ? h("small", {}, hint) : null);
  const choose = (key, values, redraw) => h("select", { onchange: (e) => set(key, e.target.value, redraw) },
    values.map((v) => h("option", { value: v, selected: v === String(settings[key]) }, v)));
  const mode = (value, title) => h("button", { type: "button", "aria-pressed": String(settings.mode === value),
    onclick: () => set("mode", value, true) }, title);
  const tool = (name) => h("label", { class: "check" },
    h("input", { type: "checkbox", checked: settings[name] && env.tools[name], disabled: !env.tools[name],
      onchange: (e) => set(name, e.target.checked) }),
    name === "builtin" ? t("builtin") : name[0].toUpperCase() + name.slice(1),
    env.tools[name] ? null : h("small", {}, t("notInstalled")));

  let warning = null;
  if (!agents && !env.tools.slither && !env.tools.mythril) warning = t("noTools");
  if (agents && !provider.key_set && provider.name !== "ollama") {
    warning = provider.name === "anthropic" ? t("keyMissingClaude") : t("keyMissing", { env: provider.key_env });
  }
  const start = h("button", { class: "button primary big", onclick: () => submit(start) }, t("start"));

  return h("section", { class: "settings" },
    h("h2", {}, t("how")),
    h("div", { class: "segmented" }, mode("static", t("modeStatic")), mode("agents", t("modeAgents"))),
    h("p", { class: "muted" }, t(agents ? "modeAgentsHint" : "modeStaticHint")),
    agents ? [
      field(t("provider"), choose("provider", env.providers.map((p) => p.name), true)),
      field(t("model"), h("input", { value: settings.model, spellcheck: "false",
        placeholder: provider.default_model || t("modelNeeded"), oninput: (e) => set("model", e.target.value.trim()) })),
      h("div", { class: "pair" },
        field(t("auditors"), choose("auditors", ["1", "2", "3"])),
        provider.name === "anthropic" ? field(t("effort"), choose("effort", ["low", "medium", "high", "xhigh", "max"])) : null),
      field(t("budget"), h("input", { type: "number", min: 1000, step: 1000, value: settings.budget,
        oninput: (e) => set("budget", e.target.value) }), t("budgetHint")),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: settings.critic,
        onchange: (e) => set("critic", e.target.checked) }), t("critic")),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: settings.secondLook,
        onchange: (e) => set("secondLook", e.target.checked) }), h("span", {}, t("secondLook"), h("br"),
        h("small", {}, t("secondLookHint")))),
    ] : null,
    h("fieldset", {}, h("legend", {}, t("analyzers")), tool("builtin"), tool("slither"), tool("mythril")),
    warning ? h("p", { class: "note" }, warning) : null,
    start);
}

async function submit(button) {
  const draft = state.draft;
  const files = draft.files.filter((f) => f.content.trim());
  if (!files.some((f) => f.name === draft.main)) return toast(t("needFile"));
  const options = {
    mode: settings.mode,
    static_tools: ["builtin", "slither", "mythril"].filter((name) => settings[name] && state.env.tools[name]),
  };
  if (settings.mode === "agents") {
    Object.assign(options, { provider: settings.provider, model: settings.model || null, critic: settings.critic,
      auditors: Number(settings.auditors), effort: settings.effort, token_budget: Number(settings.budget) || null,
      second_look: settings.secondLook });
  }
  button.disabled = true;
  button.textContent = t("starting");
  try {
    const job = await api("api/audits", { files, main: draft.main, options });
    refreshJobs();
    location.hash = `#/audit/${job.id}`;
  } catch (error) {
    toast(error.message);
    button.disabled = false;
    button.textContent = t("start");
  }
}

// ---- one audit

async function showAudit(id) {
  const view = state.view;
  const lanes = new Map();
  const log = [];
  let after = 0, running = null;
  fill(main);
  for (;;) {
    let job;
    try {
      job = await api(`api/audits/${id}?after=${after}`);
    } catch (error) {
      if (view === state.view) fill(main, h("p", { class: "empty" }, error.message));
      return;
    }
    if (view !== state.view) return;
    after = job.next;
    for (const event of job.events) follow(lanes, log, event);
    if (FINISHED.includes(job.status)) {
      const source = await api(`api/audits/${id}/source`).catch(() => ({}));
      if (view !== state.view) return;
      refreshJobs();
      return renderResult({ job, report: job.report, source });
    }
    if (!running) running = runningView(job);
    running.update(job, lanes, log);
    await new Promise((resolve) => setTimeout(resolve, 700));
    if (view !== state.view) return;
  }
}

function follow(lanes, log, event) {
  const lane = (name) => lanes.get(name) || lanes.set(name, { state: "waiting", text: "", calls: 0, tokens: 0 }).get(name);
  const name = event.agent || event.tool;
  if (event.kind === "start") {
    for (const each of [...event.static, ...event.auditors, ...(event.critic ? ["critic"] : [])]) lane(each);
  } else if (event.kind === "agent_start" || event.kind === "static_start") {
    if (name.startsWith("critic:")) lanes.delete("critic"); // large audits split the critic into critic:1, critic:2...
    lane(name).state = "working";
  } else if (event.kind === "tool_call") {
    Object.assign(lane(name), { text: event.call, tokens: event.tokens });
    lane(name).calls++;
    log.push([event.at, name, event.call]);
  } else if (event.kind === "agent_done") {
    Object.assign(lane(name), { state: event.error ? "failed" : "done", tokens: event.tokens,
      text: event.error || (event.cached ? t("fromCache") : "") });
  } else if (event.kind === "static_done") {
    Object.assign(lane(name), { state: event.ok ? "done" : "failed", text: event.ok ? t("foundN", { n: event.findings }) : event.error });
  }
}

function heading(job, ...actions) {
  return h("header", { class: "audit-head" },
    h("div", {}, h("h1", {}, job.name), h("p", { class: "muted" }, describe(job))),
    h("div", { class: "actions" }, actions));
}

function describe(job) {
  const o = job.options;
  if (!o) return "";
  const how = o.mode === "static" ? t("modeStatic") : `${o.provider}${o.model ? `:${o.model}` : ""}`;
  return [when(job.created), how, o.static_tools.join(" + ")].filter(Boolean).join(" · ");
}

// The header stays put between updates, so the Stop button never disappears under the pointer.
function runningView(first) {
  const status = h("span", { class: "status", role: "status" });
  const progress = h("div", { class: "progress" });
  const stop = h("button", { class: "button", onclick: async () => {
    stop.disabled = true;
    stop.textContent = t("stopping");
    await api(`api/audits/${first.id}/cancel`, {}).catch((error) => toast(error.message));
  } }, t("stop"));
  fill(main, heading(first, status, stop), progress);
  let drawn = -1;

  function update(job, lanes, log) {
    status.textContent = t(job.status);
    if (job.next === drawn) return;
    drawn = job.next;
    fill(progress,
      lanes.size ? h("ol", { class: "lanes" }, [...lanes].map(([name, lane]) =>
        h("li", { class: lane.state },
          h("i", { class: "pulse" }),
          h("strong", {}, name),
          h("span", { class: "now" }, lane.text || t(lane.state)),
          h("span", { class: "muted" }, [lane.calls ? t("calls", { n: lane.calls }) : "",
            lane.tokens ? t("tokens", { n: number(lane.tokens) }) : ""].filter(Boolean).join(" · "))))) : null,
      log.length ? [h("h2", {}, t("activity")), h("ol", { class: "log" }, log.slice(-40).reverse().map(([at, who, call]) =>
        h("li", {}, h("time", {}, seconds(at)), h("span", {}, who), h("code", {}, call))))] : null);
  }
  return { update };
}

// ---- results

function renderResult({ job, report, source }) {
  const live = Boolean(job.id);
  const remove = async () => {
    if (!confirm(t("delConfirm"))) return;
    try {
      await api(`api/audits/${job.id}/delete`, {});
      location.hash = "#/new";
      refreshJobs();
    } catch (error) {
      toast(error.message);
    }
  };
  const head = heading(job,
    live && report ? h("span", { class: "downloads" }, h("span", { class: "muted" }, t("download")),
      ["html", "md", "json", "sarif"].map((kind) =>
        h("a", { href: `api/audits/${job.id}/report.${kind}`, download: true }, kind.toUpperCase()))) : null,
    live ? h("button", { class: "button", onclick: remove }, t("del")) : null);
  const banner = { failed: "failedText", cancelled: "cancelledText", interrupted: "interruptedText" }[job.status];
  const parts = [head];
  if (banner) parts.push(h("div", { class: "note" }, h("p", {}, t(banner)), job.error ? h("p", {}, job.error) : null));
  if (!report) return fill(main, ...parts);
  if (report.errors.length && !job.error) {
    parts.push(h("details", { class: "note" }, h("summary", {}, `${t("warnings")} (${report.errors.length})`),
      h("ul", {}, report.errors.map((e) => h("li", {}, e)))));
  }

  const shown = { severities: new Set(SEVERITIES), rejected: true, known: true, selected: null };
  const list = h("div", { class: "findings" });
  const viewer = codeViewer(job.name, source, report, (rank) => select(rank, true));
  const visible = () => report.ranked.filter((r) => shown.severities.has(r.finding.severity)
    && (shown.rejected || r.review?.verdict !== "rejected") && (shown.known || !r.known));

  function select(rank, scrollList) {
    shown.selected = shown.selected === rank && !scrollList ? null : rank;
    drawList();
    const picked = report.ranked.find((r) => r.rank === shown.selected);
    viewer.show(picked ? picked.finding : null);
    if (scrollList) list.querySelector(".finding.on")?.scrollIntoView({ block: "nearest" });
  }

  function drawList() {
    const items = visible();
    fill(list, ...(items.length ? items.map((r) => findingItem(r, shown.selected === r.rank, () => select(r.rank)))
      : [h("p", { class: "empty" }, t(report.ranked.length ? "noMatch" : "noFindings"),
        report.ranked.length || banner ? null : h("small", {}, t("noFindingsHint")))]));
  }

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, report.ranked.filter((r) => r.finding.severity === s).length]));
  const toggle = (key, label) => h("label", { class: "check" }, h("input", { type: "checkbox",
    onchange: (e) => { shown[key] = !e.target.checked; drawList(); } }), label);
  const filters = h("div", { class: "filters" },
    h("h2", {}, t("findings")),
    SEVERITIES.filter((s) => counts[s]).map((s) => {
      const chip = h("button", { class: `chip ${s}`, "aria-pressed": "true", onclick: () => {
        if (!shown.severities.delete(s)) shown.severities.add(s);
        chip.setAttribute("aria-pressed", String(shown.severities.has(s)));
        drawList();
      } }, `${t(s)} ${counts[s]}`);
      return chip;
    }),
    report.ranked.some((r) => r.review?.verdict === "rejected") ? toggle("rejected", t("hideRejected")) : null,
    report.ranked.some((r) => r.known) ? toggle("known", t("hideKnown")) : null);

  parts.push(h("div", { class: "result" }, h("section", {}, filters, list), viewer.element), howItRan(report));
  fill(main, ...parts);
  drawList();
  const first = visible()[0];
  if (first) select(first.rank);
  else viewer.show(null);
}

function findingItem(r, open, onclick) {
  const f = r.finding;
  const verdict = r.review ? r.review.verdict : "unreviewed";
  const block = (label, text) => (text ? [h("dt", {}, label), h("dd", {}, text)] : null);
  return h("article", { class: `finding ${f.severity}${open ? " on" : ""}${verdict === "rejected" ? " rejected" : ""}` },
    h("button", { "aria-expanded": String(open), onclick },
      h("span", { class: "sev" }, t(f.severity)),
      h("span", { class: "title" }, f.vulnerability),
      h("span", { class: "place" }, h("code", {}, f.function_name), " ",
        [f.file, lineLabel(f.lines)].filter(Boolean).join(", ")),
      h("span", { class: `verdict ${verdict}` }, t(verdict), r.known ? ` · ${t("known")}` : "")),
    open ? h("dl", {},
      block(t("reason"), f.reason),
      block(t("scenario"), f.exploit_scenario),
      block(t("fix"), f.recommendation),
      r.review ? block(t("criticSays"), [r.review.criticism, " ", h("small", {}, `(${t("scores",
        { c: r.review.correctness, s: r.review.severity, p: r.review.profitability })})`)]) : null,
      f.claim ? block(t("codeCheck"), (f.claim.result === "supported" ? t("supported") + ": " : "") + f.claim.note) : null,
      block(t("sources"), r.supporting_sources.join(", "))) : null);
}

function howItRan(report) {
  const rows = [
    ...report.static_runs.map((s) => [s.tool, "–", "–", "–", s.duration_s,
      !s.ok ? s.error : (s.tool === "builtin" ? "" : `solc ${s.solc_version || "?"}, `) + t("foundN", { n: s.findings.length })]),
    ...report.traces.map((a) => [a.agent, a.turns, a.tool_calls.length, number(billable(a.usage)), a.duration_s,
      a.error || (a.cached ? t("fromCache") : "")]),
  ];
  if (!rows.length) return null;
  return h("details", { class: "ran" }, h("summary", {}, t("howItRan")),
    h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["agent", "turns", "toolUse", "tokenCol", "time"].map((k) => h("th", {}, t(k))), h("th", {}))),
      h("tbody", {}, rows.map(([name, turns, calls, tokens, time, note]) => h("tr", {}, h("td", {}, h("code", {}, name)),
        [turns, calls, tokens, seconds(time)].map((v) => h("td", { class: "num" }, String(v))), h("td", {}, note)))))));
}

// ---- code

const TOKENS = new RegExp([
  /(\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$))/,
  /("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)/,
  /\b(abstract|address|anonymous|as|assembly|bool|break|bytes\d*|calldata|catch|constant|constructor|continue|contract|delete|do|else|emit|enum|error|event|external|fallback|false|for|from|function|if|immutable|import|indexed|int\d*|interface|internal|is|library|mapping|memory|modifier|new|override|payable|pragma|private|public|pure|receive|return|returns|revert|solidity|storage|string|struct|super|this|throw|true|try|type|uint\d*|unchecked|using|var|view|virtual|while)\b/,
  /\b(\d[\w.]*)/,
].map((r) => r.source).join("|"), "g");
// characters that make code look different from what it is; show them instead of obeying them
const INVISIBLE = /([\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff])/;

function codeLines(text) {
  const lines = [[]];
  const push = (chunk, cls) => chunk.split("\n").forEach((piece, i) => {
    if (i) lines.push([]);
    piece.split(INVISIBLE).forEach((part) => {
      if (!part) return;
      const row = lines[lines.length - 1];
      if (INVISIBLE.test(part)) row.push(h("mark", {}, `U+${part.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`));
      else row.push(cls ? h("span", { class: cls }, part) : part);
    });
  });
  let last = 0;
  for (const m of text.matchAll(TOKENS)) {
    push(text.slice(last, m.index));
    push(m[0], m[1] ? "com" : m[2] ? "str" : m[3] ? "kw" : "lit");
    last = m.index + m[0].length;
  }
  push(text.slice(last));
  return lines;
}

function codeViewer(mainName, source, report, onpick) {
  const names = Object.keys(source);
  const folder = mainName.includes("/") ? mainName.slice(0, mainName.lastIndexOf("/") + 1) : "";
  // finding.file is relative to the audited file's folder, source keys to the upload
  const fileOf = (finding) => {
    if (!finding.file) return mainName;
    const out = [];
    for (const part of (folder + finding.file).split("/")) part === ".." ? out.pop() : out.push(part);
    return out.join("/");
  };
  const tabs = h("div", { class: "tabs" });
  const body = h("div", { class: "code", tabindex: "0" });
  const element = h("section", { class: "viewer" }, tabs, body);
  const wanted = new Set([mainName, ...report.ranked.map((r) => fileOf(r.finding))]);
  const files = names.filter((n) => wanted.has(n)).sort((a, b) => (b === mainName) - (a === mainName));
  let current = null;

  function open(name) {
    if (current === name) return;
    current = name;
    fill(tabs, ...(files.length > 1 ? files.map((n) => h("div", { class: `tab${n === name ? " on" : ""}` },
      h("button", { "aria-pressed": String(n === name), onclick: () => open(n) }, n))) : []));
    const marks = new Map(); // line -> the worst finding that starts there
    for (const r of report.ranked) {
      if (fileOf(r.finding) === name && r.finding.lines.length && !marks.has(r.finding.lines[0])) marks.set(r.finding.lines[0], r);
    }
    fill(body, ...codeLines(source[name].replace(/\r\n/g, "\n")).map((content, i) => {
      const mark = marks.get(i + 1);
      return h("div", { class: "ln", "data-line": i + 1 },
        mark ? h("button", { class: `no ${mark.finding.severity}`, "aria-label": t("showLine", { n: i + 1 }),
          onclick: () => onpick(mark.rank) }, String(i + 1)) : h("span", { class: "no" }, String(i + 1)),
        h("code", {}, content));
    }));
  }

  function show(finding) {
    if (!names.length) {
      fill(body, h("p", { class: "muted pad" }, t(finding?.code ? "noSource" : "noCode")),
        ...(finding?.code ? codeLines(finding.code).map((content) => h("div", { class: "ln" }, h("code", {}, content))) : []));
      return;
    }
    const name = finding && source[fileOf(finding)] !== undefined ? fileOf(finding) : current || mainName;
    open(name);
    const lines = new Set(finding && fileOf(finding) === name ? finding.lines : []);
    for (const row of body.children) row.className = lines.has(Number(row.dataset.line)) ? `ln hit ${finding.severity}` : "ln";
    const first = body.querySelector(".hit");
    if (first) body.scrollTop = first.offsetTop - body.offsetTop - 60;
  }
  return { element, show };
}

// ---- start

function route() {
  state.view++;
  renderSide();
  const audit = location.hash.match(/^#\/audit\/([\w-]+)$/);
  if (audit) showAudit(audit[1]);
  else if (location.hash === "#/file" && state.opened) {
    renderResult({ job: { name: state.opened.name }, report: state.opened.report, source: {} });
  } else renderNew();
  main.scrollTop = 0;
}

document.addEventListener("dragover", (event) => event.preventDefault());
document.addEventListener("drop", (event) => {
  event.preventDefault();
  const files = [...event.dataTransfer.files];
  if (files.length === 1 && files[0].name.endsWith(".json")) openReport(files[0]);
  else if (files.length) addFiles(files);
});
window.addEventListener("hashchange", route);

(async () => {
  try {
    [state.env, state.jobs] = await Promise.all([api("api/environment"), api("api/audits")]);
  } catch (error) {
    fill(main, h("p", { class: "empty" }, error.message));
    return;
  }
  route();
})();
