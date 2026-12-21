const $ = (id) => document.getElementById(id);
let data = null;
let selected = null;
let detailHistory = [];
const pageNames = {overview: "Network overview", library: "Detection library", guide: "Lab guide"};

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

document.querySelectorAll(".nav-item").forEach((button) => {
  button.addEventListener("click", () => {
    const page = button.dataset.page;
    document.querySelectorAll(".page").forEach((section) => { section.hidden = section.id !== page; });
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.toggle("active", item === button);
      if (item === button) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    });
    $("crumb").textContent = pageNames[page];
  });
});

function drawChart() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 760 200");
  svg.setAttribute("preserveAspectRatio", "none");
  function shape(tag, attrs, text) {
    const node = document.createElementNS(ns, tag);
    Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, value));
    if (text !== undefined) node.textContent = text;
    svg.appendChild(node);
    return node;
  }
  const max = Math.max(1, ...data.timeline.map((bin) => bin.other + bin.flagged));
  const left = 32, top = 12, bottom = 170, width = 718;
  for (let i = 0; i <= 4; i++) {
    const y = bottom - (bottom - top) * i / 4;
    shape("line", {x1:left, x2:750, y1:y, y2:y, stroke:"#dce5e9", "stroke-dasharray":"3 4"});
    shape("text", {x:24, y:y+4, fill:"#617583", "font-size":11, "text-anchor":"end"}, Math.round(max*i/4));
  }
  const step = width / data.timeline.length;
  data.timeline.forEach((bin, i) => {
    const x = left + i * step + 3, w = Math.max(2, step - 6);
    let y = bottom;
    [["other", "#bcd2da"], ["flagged", "#07877b"]].forEach(([key, color]) => {
      const h = bin[key] / max * (bottom-top);
      if (h > 0) {
        y -= h;
        const bar = shape("rect", {x, y, width:w, height:h, fill:color, rx:2});
        const title = document.createElementNS(ns, "title");
        title.textContent = bin[key] + " " + key + " connections";
        bar.appendChild(title);
      }
    });
  });
  const duration = data.duration;
  [[left, "0"], [390, Math.round(duration/120) + " min"], [750, Math.round(duration/60) + " min"]]
    .forEach(([x, label], i) => shape("text", {x, y:192, fill:"#617583", "font-size":11,
      "text-anchor": i === 0 ? "start" : i === 2 ? "end" : "middle"}, label));
  $("chart").replaceChildren(svg);
}

function renderFlows() {
  if (!data) return;
  const body = $("flow-rows");
  body.replaceChildren();
  const rows = data.flows.filter((flow) => !$("only-flagged").checked || flow.flagged);
  if (!rows.length) {
    const row = element("tr"), cell = element("td", "No flows match these settings.");
    cell.colSpan = 6; row.appendChild(cell); body.appendChild(row);
  }
  rows.forEach((flow) => {
    const row = element("tr");
    const key = [flow.src, flow.dst, flow.dport].join("|");
    if (selected === key) row.classList.add("selected");
    const source = element("td"), button = element("button", flow.src, "flow-button");
    button.addEventListener("click", () => {
      selected = key;
      const size = flow.size_score === null ? "Unavailable" : flow.size_score.toFixed(3);
      $("details").textContent = flow.src + " → " + flow.dst + ":" + flow.dport +
        " · Median interval: " + flow.median_interval_s + " s · Interval score: " +
        flow.interval_score.toFixed(3) + " · Size score: " + size;
      renderFlows();
    });
    source.appendChild(button); row.appendChild(source);
    [flow.dst, flow.dport, flow.connections, flow.score.toFixed(3)].forEach((value) => {
      row.appendChild(element("td", value));
    });
    const status = element("td");
    status.appendChild(element("span", flow.flagged ? "Flagged" : "Observed",
      flow.flagged ? "badge flagged" : "badge"));
    row.appendChild(status); body.appendChild(row);
  });
}

function renderRules() {
  if (!data) return;
  const engine = $("engine-filter").value;
  const search = $("rule-search").value.trim().toLowerCase();
  const rules = data.rules.filter((rule) => (engine === "All engines" || rule.engine === engine) &&
    [rule.name, rule.engine, ...rule.techniques].join(" ").toLowerCase().includes(search));
  $("rule-count").textContent = rules.length + " of " + data.rules.length + " rules";
  const list = $("rule-list");
  list.replaceChildren();
  if (!rules.length) list.appendChild(element("p", "No matching rules."));
  rules.forEach((rule) => {
    const card = element("article", undefined, "rule-card"), info = element("div");
    const title = element("button", rule.name, "rule-link");
    title.addEventListener("click", () => openDetail({type:"rule", id:rule.id}));
    info.appendChild(title);
    info.appendChild(element("small", rule.file + (rule.sid ? " · SID " + rule.sid : "")));
    const tags = element("div", undefined, "rule-tags");
    tags.appendChild(element("span", rule.engine, "badge"));
    rule.techniques.forEach((tag) => tags.appendChild(techniqueButton(tag)));
    const view = element("button", "View details →", "secondary");
    view.addEventListener("click", () => openDetail({type:"rule", id:rule.id}));
    tags.appendChild(view);
    card.append(info, tags); list.appendChild(card);
  });
}

function techniqueButton(id) {
  const button = element("button", id, "technique-link");
  button.setAttribute("aria-label", "Explore ATT&CK technique " + id);
  button.addEventListener("click", () => openDetail({type:"technique", id}));
  return button;
}

function techniqueUrl(id) {
  if (!/^T\d{4}(?:\.\d{3})?$/.test(id)) return null;
  return "https://attack.mitre.org/techniques/" + id.split(".").join("/") + "/";
}

function openDetail(view, push = true) {
  if (!data) return;
  const dialog = $("detail-dialog"), content = $("dialog-content");
  if (!dialog.open) detailHistory = [];
  if (push) detailHistory.push(view);
  content.replaceChildren();
  $("dialog-back").hidden = detailHistory.length < 2;
  if (view.type === "rule") {
    const rule = data.rules.find((item) => item.id === view.id);
    if (!rule) return;
    content.appendChild(element("div", rule.engine + " RULE", "eyebrow"));
    const heading = element("h2", rule.name); heading.id = "dialog-title";
    content.appendChild(heading);
    content.appendChild(element("p", rule.description, "detail-description"));
    const tags = element("div", undefined, "detail-tags");
    rule.techniques.forEach((id) => tags.appendChild(techniqueButton(id)));
    content.appendChild(tags);
    const sourceLink = element("a", "View source on GitHub ↗", "detail-external");
    sourceLink.href = "https://github.com/navxxnnn/home-soc-detection-lab/blob/main/" + rule.file;
    sourceLink.target = "_blank"; sourceLink.rel = "noreferrer";
    content.appendChild(sourceLink);
    content.appendChild(element("h3", "Rule source"));
    const code = element("pre", rule.source, "rule-source");
    code.tabIndex = 0; content.appendChild(code);
  } else {
    const related = data.rules.filter((rule) => rule.techniques.includes(view.id));
    content.appendChild(element("div", "ATT&CK TECHNIQUE", "eyebrow"));
    const heading = element("h2", view.id); heading.id = "dialog-title";
    content.appendChild(heading);
    content.appendChild(element("p", related.length + " related rules in this repository.", "detail-description"));
    const url = techniqueUrl(view.id);
    if (url) {
      const link = element("a", "Open MITRE ATT&CK reference ↗", "detail-external");
      link.href = url; link.target = "_blank"; link.rel = "noreferrer";
      content.appendChild(link);
    }
    content.appendChild(element("h3", "Related detections"));
    const list = element("div", undefined, "related-rules");
    related.forEach((rule) => {
      const button = element("button", undefined, "related-rule");
      button.appendChild(element("strong", rule.name));
      button.appendChild(element("small", rule.engine + " · " + rule.file));
      button.addEventListener("click", () => openDetail({type:"rule", id:rule.id}));
      list.appendChild(button);
    });
    content.appendChild(list);
  }
  if (!dialog.open) dialog.showModal();
  $("dialog-close").focus();
}

$("dialog-close").addEventListener("click", () => $("detail-dialog").close());
$("dialog-back").addEventListener("click", () => {
  if (detailHistory.length < 2) return;
  detailHistory.pop();
  openDetail(detailHistory[detailHistory.length - 1], false);
});
$("detail-dialog").addEventListener("close", () => { detailHistory = []; });
$("detail-dialog").addEventListener("click", (event) => {
  if (event.target === $("detail-dialog")) $("detail-dialog").close();
});

async function refresh() {
  $("error").hidden = true;
  $("apply").disabled = true;
  const query = new URLSearchParams({threshold:$("threshold").value,
    min_conns:$("minimum").value, allow:$("allow").value});
  try {
    const response = await fetch("/api/dashboard?" + query);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Unable to load dashboard");
    data = result; selected = null;
    $("details").textContent = "Select a flow to see its scoring details.";
    ["connections", "pairs", "flagged", "rules"].forEach((key) => {
      $(key).textContent = data.summary[key].toLocaleString();
    });
    $("engines").textContent = Object.entries(data.summary.engines).map(([k,v]) => v+" "+k).join(" · ");
    drawChart(); renderFlows(); renderRules();
  } catch (error) {
    $("error").textContent = error.message;
    $("error").hidden = false;
  } finally {
    $("apply").disabled = false;
  }
}
$("threshold").addEventListener("input", () => { $("threshold-value").textContent = Number($("threshold").value).toFixed(2); });
$("apply").addEventListener("click", refresh);
$("reset").addEventListener("click", () => {
  $("threshold").value = "0.8"; $("threshold-value").textContent = "0.80";
  $("minimum").value = "10"; $("allow").value = ""; $("only-flagged").checked = false;
  refresh();
});
$("only-flagged").addEventListener("change", renderFlows);
$("engine-filter").addEventListener("change", renderRules);
$("rule-search").addEventListener("input", renderRules);
refresh();
