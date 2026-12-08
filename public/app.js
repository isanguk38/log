const app = document.querySelector("#app"),
  $ = (v) => document.querySelector(v);
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const labels = { critical: "심각", warning: "경고", normal: "정상", unknown: "판단 보류" };
const fields = {
  time: "시간", level: "레벨", message: "메시지", user: "사용자 ID", session: "세션 ID", trace: "Trace ID",
  request: "Request ID", ip: "IP", path: "API 경로", method: "메서드", status: "응답 코드", duration: "응답 시간",
};
const views = { explorer: "로그 탐색기", flows: "API 호출 흐름", training: "전처리 · 학습", results: "분류 결과", incidents: "발견된 패턴" };
const s = {
  profiles: [], profile: null, view: "explorer",
  files: [], fileId: null,
  // explorer (works on the file itself)
  range: { start: "", end: "" }, base: "", q: "", regex: false, severities: [],
  ov: null, ovLoading: false, hits: null, searching: false, sel: null, focusGroup: null,
  flow: null, flowLoading: false, identity: "",
  // processed data
  result: null, overview: { models: [], jobs: [], uploads: [], runs: [] }, patterns: [], selected: null, context: [],
  query: { sort: "severity" }, offset: 0, busy: false,
  // pipeline
  pre: null, preLoading: false, preOptions: { label: "none", labelField: "", role: "training", offset: 540, base: "" }, lastUpload: null, uploadCounts: null,
};
let toastTimer, revision = 0;

async function api(path, body) {
  const r = await fetch("/api/" + path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw Error(data.error || "요청 실패");
  return data;
}
const ep = (a) => "profiles/" + s.profile.id + "/" + a;
const currentFile = () => s.files.find((f) => f.id === s.fileId);
function fileApi(action, params = {}) {
  const q = new URLSearchParams();
  const all = { start: s.range.start, end: s.range.end, base_date: s.base, ...params };
  for (const [k, v] of Object.entries(all)) if (v !== "" && v !== undefined && v !== null) q.set(k, v);
  return api(ep(`file/${s.fileId}/${action}`) + "?" + q);
}
function toast(message, error = false) {
  $("#toast").textContent = message;
  $("#toast").className = "show " + (error ? "error" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("#toast").className = ""), 6000);
}
const badge = (k) => `<span class="badge ${k}"><i></i>${labels[k] || k}</span>`;
const num = (n) => Number(n || 0).toLocaleString();
function date(value, full = false) {
  if (!value) return "시간 미해석";
  const d = new Date(value);
  return isNaN(d) ? value : new Intl.DateTimeFormat("ko-KR", {
    timeZone: "Asia/Seoul", ...(full ? { month: "2-digit", day: "2-digit" } : {}),
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  }).format(d);
}
// File times are the log's own wall clock: show them as written, no time-zone shift.
const wall = (v, withDate = true) => (v ? (withDate ? v.replace("T", " ").slice(0, 19) : v.slice(11, 19)) : "—");
function eventTime(event, full = false) {
  if (event.ts) return date(event.ts, full) + (full && event.derived_time ? " · 날짜 보완" : "");
  if (event.clock) return event.clock + (full ? " · 날짜 없음" : "");
  return event.error ? "시간 해석 실패" : "시간 없음";
}
function config() {
  return s.profile ? JSON.parse(s.profile.config) : { mapping: {}, offset: 540, encoding: "utf-8-sig" };
}
function highlight(text, query, regex = false) {
  if (!query) return esc(text);
  let pattern;
  try {
    pattern = new RegExp(regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  } catch {
    return esc(text);
  }
  let out = "", last = 0;
  for (const m of text.matchAll(pattern)) {
    if (!m[0]) break;
    out += esc(text.slice(last, m.index)) + "<mark>" + esc(m[0]) + "</mark>";
    last = m.index + m[0].length;
  }
  return out + esc(text.slice(last));
}

/* ---------- shell ---------- */
let renderedKey, viewerKey;
// A re-render must not cost the user what they were typing, where they were focused or how far they had scrolled.
function captureUi() {
  const active = document.activeElement;
  const dirty = [...app.querySelectorAll("form[id] [name][data-dirty]")].map((el) => ({ form: el.form.id, name: el.name, value: el.type === "checkbox" ? el.checked : el.value }));
  let focus = null;
  if (active && active !== document.body && app.contains(active)) {
    if (active.form?.id && active.name) focus = { sel: `#${active.form.id} [name="${active.name}"]`, start: active.selectionStart, end: active.selectionEnd };
    else if (active.id) focus = { sel: "#" + active.id };
    else if (active.dataset.action) focus = { sel: `[data-action="${active.dataset.action}"]` + ["value", "id", "view", "dir", "index"].filter((k) => active.dataset[k] !== undefined).map((k) => `[data-${k}="${CSS.escape(active.dataset[k])}"]`).join("") };
  }
  const box = $("#viewer");
  const viewer = box && vScrollTo === null && viewerKey === currentViewerKey() ? { first: vFirst(box), left: box.scrollLeft } : null;
  return { dirty, focus, viewer };
}
function restoreUi({ dirty, focus, viewer }) {
  for (const d of dirty) {
    const el = app.querySelector(`#${d.form} [name="${d.name}"]`);
    if (!el) continue;
    if (el.type === "checkbox") el.checked = d.value;
    else el.value = d.value;
    el.dataset.dirty = "1";
  }
  if (viewer && vScrollTo === null) {
    vScrollTo = viewer.first;
    vScrollLeft = viewer.left;
  }
  return () => {
    const el = focus && app.querySelector(focus.sel);
    if (!el) return;
    el.focus({ preventScroll: true });
    try {
      if (focus.start !== undefined && focus.start !== null) el.setSelectionRange(focus.start, focus.end);
    } catch {}
  };
}
function clean() {
  app.querySelectorAll("[data-dirty]").forEach((el) => delete el.dataset.dirty);
}
function render() {
  const key = s.profile?.id + s.view;
  const keepScroll = renderedKey === key;
  const oldTable = $(".table-scroll");
  const top = keepScroll ? oldTable?.scrollTop || 0 : 0;
  const focusedRow = document.activeElement?.closest("tr[data-id]")?.dataset.id;
  const ui = keepScroll ? captureUi() : { dirty: [], focus: null, viewer: null };
  renderedKey = key;
  const navigation = Object.entries(views).map(([k, name]) =>
    `<button data-action="nav" data-view="${k}" class="nav ${s.view === k ? "active" : ""}" ${s.view === k ? 'aria-current="page"' : ""}>${name}</button>`).join("");
  app.innerHTML = `<aside class="sidebar">
    <a class="brand" href="/">LOG<span>SCOPE</span></a>
    <div class="profile-select">
      <label>분석 프로필<select id="profile" ${s.profiles.length ? "" : "disabled"}>${s.profiles.map((p) => `<option value="${p.id}" ${p.id === s.profile?.id ? "selected" : ""}>${esc(p.name)}</option>`).join("") || "<option>프로필 없음</option>"}</select></label>
      <button data-action="new-profile" class="text-button">＋ 새 프로필</button>
    </div>
    <nav aria-label="분석 메뉴">${navigation}</nav>
    <div class="sidebar-help">${s.profile ? '<button class="text-button" data-action="manage-profile">프로필 관리</button>' : ""}<button class="text-button" data-action="help">사용 안내</button></div>
  </aside>
  <main><div class="content workspace workspace-${s.view}">
    <section class="page-heading"><h1>${views[s.view]}</h1>${s.profile ? `<div class="heading-tools">${statusStrip()}<button class="primary" data-action="open">＋ 로그 열기</button></div>` : ""}</section>
    ${!s.profile ? welcome() : { explorer, flows, training, results, incidents }[s.view]()}
  </div></main><dialog id="modal" aria-labelledby="dialog-title"></dialog>`;
  $(".table-scroll")?.scrollTo(0, top);
  if (focusedRow) [...app.querySelectorAll("tr[data-id]")].find((r) => r.dataset.id === focusedRow)?.focus({ preventScroll: true });
  const refocus = restoreUi(ui);
  viewerKey = currentViewerKey();
  mountViewer();
  refocus();
}
function jobStatus(job) {
  const status = { queued: "대기", running: "처리 중", succeeded: "완료", failed: "실패" }[job.status];
  const count = Number.isInteger(job.processed) ? " · " + job.processed.toLocaleString() + "건" : "";
  return (job.phase || status) + " · " + job.progress + "%" + count;
}
function statusStrip() {
  const job = s.overview.jobs.find((j) => ["running", "queued"].includes(j.status));
  const model = s.profile.active_model ? "활성 모델 " + s.profile.active_model.slice(0, 8) : "모델 없음 · 기본 규칙으로 심각도 표시";
  return `<span class="status-text dim" role="status">${job ? jobStatus(job) : model}</span><button class="text-button" data-action="refresh">새로고침</button>`;
}
function welcome() {
  if (s.profile && !s.filesLoaded) return '<p class="dim padded" role="status">열린 파일 불러오는 중…</p>';
  if (!s.profile)
    return `<section class="empty card"><h2>분석 프로필이 없습니다</h2><div><button class="primary" data-action="new-profile">프로필 만들기</button><button class="secondary" data-action="demo">샘플 로그 열기</button></div></section>`;
  return `<section class="empty card"><h2>열린 로그가 없습니다</h2><p class="dim">파일 경로를 입력하면 가져오기 없이 바로 열고 검색합니다.</p><div><button class="primary" data-action="open">로그 열기</button><button class="secondary" data-action="demo">샘플 로그 열기</button></div></section>`;
}

/* ---------- explorer: the file itself ---------- */
function fileTabs() {
  return `<div class="file-tabs" role="tablist" aria-label="열린 파일">${s.files.map((f) =>
    `<div class="file-tab ${f.id === s.fileId ? "active" : ""}" role="presentation"><button role="tab" aria-selected="${f.id === s.fileId}" data-action="file" data-id="${f.id}" title="${esc(f.path || f.name)}">${esc(f.name)}${f.missing ? " · 없음" : ""}</button><button class="tab-close" data-action="close-file" data-id="${f.id}" aria-label="${esc(f.name)} 닫기">×</button></div>`).join("")}</div>`;
}
function explorer() {
  if (!s.files.length) return welcome();
  const f = currentFile();
  if (!f) return fileTabs();
  if (f.missing) return fileTabs() + `<section class="empty card"><h2>파일을 열 수 없습니다</h2><p class="dim">${esc(f.error)}</p></section>`;
  if (!f.done) return fileTabs() + `<p class="dim padded" role="status">줄 위치 계산 중 · ${f.progress}%</p>`;
  const counts = s.ov?.counts || {};
  const sev = (k) => `<button type="button" class="severity-control ${k}" data-action="file-severity" data-value="${k}" aria-pressed="${s.severities.includes(k)}"><i></i>${labels[k]} <b>${s.ov ? num(counts[k]) : "…"}</b></button>`;
  return `${fileTabs()}
  <form id="file-query" class="query-bar file-query">
    <input name="q" type="search" aria-label="로그 검색" placeholder="검색어 입력 후 Enter  ( / )" value="${esc(s.q)}" autocomplete="off" spellcheck="false">
    <label class="inline-check"><input type="checkbox" name="regex" ${s.regex ? "checked" : ""}> 정규식</label>
    <div class="time-range">
      <label>시작<input type="datetime-local" step="1" name="start" value="${esc(s.range.start || (f.first || "").slice(0, 19))}" ${f.kind ? "" : "disabled"}></label>
      <span aria-hidden="true">~</span>
      <label title="이 시각 직전까지 봅니다. 비우면 파일 끝까지">종료<input type="datetime-local" step="1" name="end" value="${esc(s.range.end || "")}" ${f.kind ? "" : "disabled"}></label>
    </div>
    <button class="primary" type="submit">적용</button>
    <button class="text-button" type="button" data-action="file-reset">초기화</button>
  </form>
  <div class="file-meta">
    <div class="severity-strip" role="group" aria-label="심각도 우선 보기">${sev("critical")}${sev("warning")}</div>
    <span class="dim">${f.kind ? `${esc(wall(f.first))} ~ ${esc(wall(f.last))}` : "시간 값 없음"} · ${num(f.lines)}줄 · ${(f.size / 1048576).toFixed(1)}MB</span>
    ${f.kind === "clock" ? `<label class="inline-date">첫 줄 날짜<input type="date" id="base-date" value="${esc(s.base || f.base_date || "")}"></label>` : ""}
  </div>
  ${timeline()}
  <div class="discover">
    ${problemPanel()}
    <section class="viewer-pane" aria-label="로그 내용">
      <div class="viewer-head">${viewerHead()}</div>
      <div id="viewer" class="viewer" tabindex="0" aria-label="로그 줄 목록"><div class="v-spacer"><div class="v-window"></div></div></div>
      ${s.sel !== null ? `<div class="line-detail" id="line-detail"><div class="section-title"><h3>${num(s.sel + 1)}행</h3><div><button class="text-button" data-action="line-context" ${s.hits ? "" : "hidden"}>앞뒤 문맥 보기</button><button class="text-button" data-action="line-copy">복사</button><button class="icon-button" data-action="line-close" aria-label="선택 해제 (Esc)" title="선택 해제 (Esc)">×</button></div></div><pre id="line-text"></pre></div>` : ""}
    </section>
  </div>`;
}
function timeline() {
  const rows = s.ov?.timeline || [];
  if (!rows.length) return s.ovLoading ? '<div class="timeline loading" aria-hidden="true"></div>' : "";
  const max = Math.max(1, ...rows.map((r) => r.lines));
  const pmax = Math.max(1, ...rows.map((r) => r.critical + r.warning));
  return `<div class="timeline" role="group" aria-label="시간대별 로그량 · 구간을 누르면 그 시간대만 봅니다">${rows.map((r) =>
    `<button class="t-bar" data-action="t-bar" data-start="${r.start}" data-end="${r.end}" title="${esc(wall(r.start))} ~ ${esc(wall(r.end, false))} · ${num(r.lines)}줄${r.critical ? " · 심각 " + r.critical : ""}${r.warning ? " · 경고 " + r.warning : ""}"><i class="vol" style="height:${(r.lines / max) * 100}%"></i>${r.critical + r.warning ? `<i class="prob ${r.critical ? "critical" : "warning"}" style="height:${Math.max(12, ((r.critical + r.warning) / pmax) * 100)}%"></i>` : ""}</button>`).join("")}</div>
  <div class="chart-times"><span>${esc(wall(rows[0].start))}</span><span>${esc(wall(rows.at(-1).end))}</span></div>`;
}
function problemPanel() {
  const groups = (s.ov?.groups || []).filter((g) => !s.severities.length || s.severities.includes(g.severity));
  const body = s.ovLoading && !s.ov ? '<p class="dim padded" role="status">문제 로그 찾는 중…</p>'
    : groups.length ? groups.map((g, i) => `<button class="problem ${g.severity} ${s.focusGroup === g.pattern ? "active" : ""}" data-action="problem" data-index="${(s.ov.groups.indexOf(g))}"><span class="problem-top">${badge(g.severity)}<b>${num(g.count)}건</b></span><code>${esc(g.sample.slice(0, 220))}</code></button>`).join("")
    : '<p class="dim padded">이 기간에 오류·경고 로그가 없습니다.</p>';
  return `<aside class="problem-pane" aria-label="심각도 순 문제 로그"><div class="section-title"><h3>문제 로그 · 심각도 순</h3>${s.ovLoading && s.ov ? '<span class="dim">갱신 중…</span>' : ""}</div><div class="problem-list">${body}</div></aside>`;
}
function viewerHead() {
  const f = currentFile();
  const range = vRange();
  if (s.searching) return '<span role="status">검색 중…</span>';
  if (s.hits) {
    const idx = s.sel !== null ? s.hits.hits.indexOf(s.sel) : -1;
    return `<span><b>${num(s.hits.total)}</b>줄 일치${s.hits.capped ? ` · 처음 ${num(s.hits.hits.length)}줄 표시` : ""}${s.hits.label ? " · " + esc(s.hits.label) : ""}</span>
      <div class="viewer-tools"><button class="secondary small" data-action="hit" data-dir="-1" ${s.hits.hits.length ? "" : "disabled"}>이전</button><span class="dim">${idx >= 0 ? num(idx + 1) + " / " : ""}${num(s.hits.hits.length)}</span><button class="secondary small" data-action="hit" data-dir="1" ${s.hits.hits.length ? "" : "disabled"}>다음</button><button class="text-button" data-action="clear-hits">전체 줄 보기</button></div>`;
  }
  return `<span>${num(range[1] - range[0])}줄${s.range.start || s.range.end ? " · 선택 기간" : ""}</span>
    <form id="goto" class="viewer-tools"><label class="inline-date">줄 이동<input name="line" inputmode="numeric" pattern="[0-9]*" size="8" aria-label="이동할 줄 번호"></label></form>`;
}

/* virtual list: only the visible lines exist in the DOM */
const ROW = 22, MAX_SPACER = 8_000_000;
const vcache = new Map();
let vPending = new Set(), vScrollTo = null, vScrollLeft = 0, vEnsure = null, vFetchTimer;
const vRange = () => s.vrange || [0, currentFile()?.lines || 0];
// Same key means the same list of lines, so its scroll position still applies.
const currentViewerKey = () => [s.fileId, s.hits ? `${s.hits.label || s.q}|${s.hits.total}|${s.hits.hits[0]}` : "all", vRange().join("-")].join("|");
function vCount() {
  if (s.hits) return s.hits.hits.length;
  const r = vRange();
  return r[1] - r[0];
}
function vLine(i) {
  if (s.hits) return s.hits.hits[i];
  return vRange()[0] + i;
}
function vGeometry(box) {
  const n = vCount(), visible = Math.max(1, Math.floor(box.clientHeight / ROW));
  const height = Math.min(n * ROW, MAX_SPACER);
  return { n, visible, height, max: Math.max(0, height - box.clientHeight) };
}
function vFirst(box) {
  const g = vGeometry(box);
  if (g.n * ROW <= MAX_SPACER) return Math.floor(box.scrollTop / ROW);
  return Math.round((box.scrollTop / Math.max(1, g.max)) * Math.max(0, g.n - g.visible));
}
function vScroll(box, index) {
  const g = vGeometry(box);
  index = Math.max(0, Math.min(index, g.n - 1));
  box.scrollTop = g.n * ROW <= MAX_SPACER ? index * ROW : (index / Math.max(1, g.n - g.visible)) * g.max;
}
function mountViewer() {
  const box = $("#viewer");
  if (!box) return;
  const g = vGeometry(box);
  box.querySelector(".v-spacer").style.height = Math.max(g.height, box.clientHeight) + "px";
  box.addEventListener("scroll", drawViewer, { passive: true });
  if (vScrollTo !== null) {
    vScroll(box, vScrollTo);
    box.scrollLeft = vScrollLeft;
    vScrollTo = null;
    vScrollLeft = 0;
  }
  if (vEnsure !== null) {
    // Keep the chosen line on screen when the detail panel takes space or the keyboard moves past the edge.
    const index = s.hits ? s.hits.hits.indexOf(vEnsure) : vEnsure - vRange()[0];
    const first = vFirst(box), visible = Math.max(1, Math.floor(box.clientHeight / ROW));
    if (index >= 0 && (index < first || index >= first + visible)) vScroll(box, index < first ? index : index - visible + 1);
    vEnsure = null;
  }
  drawViewer();
  showLineDetail();
}
function selectLine(line) {
  if (line === null || line === undefined) return;
  s.sel = line;
  vEnsure = line;
  render();
}
function moveSelection(step) {
  const n = vCount();
  if (!n) return;
  const index = s.sel === null ? -1 : s.hits ? s.hits.hits.indexOf(s.sel) : s.sel - vRange()[0];
  const next = index < 0 ? vFirst($("#viewer")) : Math.max(0, Math.min(n - 1, index + step));
  selectLine(vLine(next));
}
function drawViewer() {
  const box = $("#viewer");
  if (!box) return;
  const n = vCount();
  const win = box.querySelector(".v-window");
  win.style.transform = `translateY(${box.scrollTop}px)`;
  if (!n) {
    win.innerHTML = `<p class="no-results">${s.hits ? "일치하는 줄이 없습니다. 검색어나 기간을 바꿔 보세요." : "이 기간에 로그가 없습니다."}</p>`;
    return;
  }
  const first = vFirst(box), count = Math.ceil(box.clientHeight / ROW) + 1;
  const missing = [];
  let html = "";
  for (let i = first; i < Math.min(n, first + count); i++) {
    const line = vLine(i), row = vcache.get(line);
    if (!row) missing.push(line);
    const text = row ? row.text : "";
    html += `<div class="v-row ${row?.severity || ""} ${s.sel === line ? "selected" : ""}" data-line="${line}" role="row"><span class="v-num">${line + 1}</span><span class="v-text">${row ? highlight(text.length > 2000 ? text.slice(0, 2000) + " …" : text, s.hits && !s.hits.label ? s.q : "", s.regex) : '<span class="dim">…</span>'}</span></div>`;
  }
  win.innerHTML = html;
  if (missing.length) {
    clearTimeout(vFetchTimer);
    vFetchTimer = setTimeout(() => fetchLines(missing), 40);
  }
}
async function fetchLines(lines) {
  const want = lines.filter((l) => !vPending.has(l) && !vcache.has(l));
  if (!want.length || !s.fileId) return;
  want.forEach((l) => vPending.add(l));
  const file = s.fileId;
  try {
    let rows;
    if (s.hits) rows = (await fileApi("pick", { lines: want.slice(0, 400).join(","), start: "", end: "" })).rows;
    else {
      const from = Math.max(0, Math.min(...want) - 50);
      rows = (await fileApi("lines", { from, count: Math.min(600, Math.max(...want) - from + 100), start: "", end: "" })).rows;
    }
    if (file !== s.fileId) return;
    if (vcache.size > 30000) vcache.clear();
    for (const r of rows) vcache.set(r.n, r);
    drawViewer();
    showLineDetail();
  } catch (e) {
    toast(e.message, true);
  } finally {
    want.forEach((l) => vPending.delete(l));
  }
}
function showLineDetail() {
  const pre = $("#line-text");
  if (!pre || s.sel === null) return;
  const row = vcache.get(s.sel);
  pre.textContent = row ? row.text + (row.cut ? "\n… (긴 줄 일부만 표시)" : "") : "불러오는 중…";
  if (!row) fetchLines([s.sel]);
}
function jumpTo(line, { select = true } = {}) {
  if (select) s.sel = line;
  const index = s.hits ? Math.max(0, s.hits.hits.indexOf(line)) : line - vRange()[0];
  vScrollTo = Math.max(0, index - 5);
  render();
}

async function loadOverview() {
  if (!s.fileId) return;
  const rev = ++revision, file = s.fileId;
  s.ovLoading = true;
  render();
  try {
    const ov = await fileApi("overview");
    if (rev !== revision || file !== s.fileId) return;
    s.ov = ov;
  } catch (e) {
    toast(e.message, true);
  } finally {
    if (rev === revision) {
      s.ovLoading = false;
      render();
    }
  }
}
async function runSearch() {
  if (!s.q && !s.severities.length) {
    s.hits = null;
    render();
    return;
  }
  const file = s.fileId, rev = ++searchRev;
  s.searching = true;
  s.focusGroup = null;
  render();
  try {
    const result = await fileApi("search", { q: s.q, regex: s.regex ? "1" : "", severity: s.severities.join(",") });
    if (rev !== searchRev || file !== s.fileId) return;
    s.hits = result;
    s.sel = result.hits[0] ?? null;
    vScrollTo = 0;
  } catch (e) {
    toast(e.message, true);
  } finally {
    if (rev === searchRev) {
      s.searching = false;
      render();
    }
  }
}
let searchRev = 0;
async function applyFileQuery() {
  s.sel = null;
  s.flow = null;
  vScrollTo = 0;
  const file = s.fileId;
  s.vrange = (await fileApi("range")).range;   // binary search on the time index: instant
  if (file !== s.fileId) return;
  render();
  await Promise.all([loadOverview(), runSearch()]);
}
async function selectFile(id) {
  clean();
  s.fileId = id;
  s.range = { start: "", end: "" };
  s.base = "";
  s.q = "";
  s.severities = [];
  s.hits = null;
  s.ov = null;
  s.vrange = null;
  s.sel = null;
  s.flow = null;
  s.pre = null;
  vcache.clear();
  vScrollTo = 0;
  await waitIndexed();
  if (s.view === "flows") await loadFlows();
  else if (s.view === "training") await loadPreview();
  else await loadOverview();
}
async function waitIndexed() {
  for (;;) {
    const f = currentFile();
    if (!f || f.done || f.missing) return;
    render();
    await new Promise((r) => setTimeout(r, 300));
    const info = await fileApi("state", { start: "", end: "" });
    s.files = s.files.map((x) => (x.id === info.id ? info : x));
  }
}

/* ---------- API flows ---------- */
async function loadFlows(identity = s.identity) {
  if (!s.fileId) return;
  const file = s.fileId;
  s.flowLoading = true;
  render();
  try {
    const result = await fileApi("flows", { identity });
    if (file !== s.fileId) return;
    s.flow = result;
    s.identity = result.identity;
  } catch (e) {
    toast(e.message, true);
  } finally {
    s.flowLoading = false;
    render();
  }
}
function flows() {
  if (!s.files.length) return welcome();
  const f = currentFile();
  const head = `${fileTabs()}<form id="flow-query" class="query-bar"><div class="time-range">
      <label>시작<input type="datetime-local" step="1" name="start" value="${esc(s.range.start || (f?.first || "").slice(0, 19))}" ${f?.kind ? "" : "disabled"}></label><span aria-hidden="true">~</span>
      <label title="이 시각 직전까지 봅니다. 비우면 파일 끝까지">종료<input type="datetime-local" step="1" name="end" value="${esc(s.range.end)}" ${f?.kind ? "" : "disabled"}></label></div>
      ${s.flow?.identities.length ? `<label>연결 기준<select name="identity">${s.flow.identities.map((i) => `<option value="${esc(i.key)}" ${i.key === s.flow.identity ? "selected" : ""}>${esc(i.key)} · ${num(i.count)}</option>`).join("")}</select></label>` : ""}
      <button class="primary" type="submit">분석</button></form>`;
  if (s.flowLoading || !s.flow) return head + '<p class="dim padded" role="status">요청과 식별자를 찾는 중… 큰 파일은 십여 초 걸릴 수 있습니다.</p>';
  const fl = s.flow;
  if (!fl.requests) return head + '<section class="empty card"><h2>API 요청 로그를 찾지 못했습니다</h2><p class="dim">"GET /경로" 또는 Spring의 "processing GET request for [...]" 형식을 인식합니다.</p></section>';
  const pair = (t) => `<div class="pair" role="row"><code title="${esc(t.from)}">${esc(t.from)}</code><span aria-label="다음">→</span><code title="${esc(t.to)}">${esc(t.to)}</code><b>${num(t.count)}회</b></div>`;
  return `${head}
  <div class="flow-facts"><div><b>${num(fl.requests)}</b><span>API 요청</span></div><div><b>${num(fl.requests - fl.missing)}</b><span>${esc(fl.identity || "식별자")} 연결</span></div><div><b>${num(fl.total_flows)}</b><span>식별자 수</span></div></div>
  ${fl.identity ? "" : '<p class="info-banner">요청에 함께 기록된 사용자·세션 식별자가 없어 사용자별 흐름을 만들 수 없습니다. 아래는 전체 요청 순서입니다.</p>'}
  <div class="flow-grid">
    <section class="card"><div class="section-title"><h3>${fl.identity ? `같은 ${esc(fl.identity)}의 다음 호출` : "연속 호출"}</h3></div>${(fl.identity ? fl.transitions : fl.sequence).map(pair).join("") || '<p class="dim padded">연속 호출이 없습니다.</p>'}</section>
    <section class="card"><div class="section-title"><h3>많이 호출된 API</h3></div>${fl.apis.map((a) => `<div class="pair api" role="row"><code title="${esc(a.api)}">${esc(a.api)}</code><b>${num(a.count)}회</b></div>`).join("")}</section>
  </div>
  ${fl.flows.length ? `<section class="flow-list" aria-label="식별자별 호출 흐름"><div class="section-title"><h3>${esc(fl.identity)}별 호출 순서</h3><span class="dim">요청 많은 순 · 최대 200개</span></div>${fl.flows.map((g) =>
    `<details class="flow-card"><summary><b>${esc(g.identity)}</b><span class="dim">${esc(wall(g.first))} ~ ${esc(wall(g.last, false))}</span><span class="flow-count">${num(g.count)}개 요청${g.problems ? ` <em>문제 ${g.problems}</em>` : ""}</span></summary><ol class="flow-steps">${g.steps.map((st) =>
      `<li class="${st.severity}"><button data-action="goto-line" data-line="${st.line}"><time>${esc(wall(st.time, false))}</time><b>${esc(st.method)}</b><code>${esc(st.path)}</code>${st.severity ? badge(st.severity) : ""}</button></li>`).join("")}</ol>${g.truncated ? '<p class="dim">처음 300개 요청만 표시합니다.</p>' : ""}</details>`).join("")}</section>` : ""}
  <p class="footnote">요청 줄 다음에 기록된 식별자로 연결합니다. 동시 요청이 섞인 로그에서는 일부 연결이 틀릴 수 있고, 시간순으로 이어진 호출이 원인·결과를 뜻하지는 않습니다.</p>`;
}

/* ---------- pipeline: preprocess → (answers → train → post) | classify ---------- */
async function loadPreview() {
  if (!s.fileId) return;
  const file = s.fileId;
  s.preLoading = true;
  render();
  try {
    const o = s.preOptions;
    const result = await api(ep("preview-file"), {
      file, suggest: !s.pre, config: { ...config(), offset: Number(o.offset), base_date: o.base || null, mapping: config().mapping },
      label: { mode: o.label, field: o.labelField },
    });
    if (file !== s.fileId) return;
    s.pre = result;
    if (!o.base && result.base_date) o.base = result.base_date;
  } catch (e) {
    toast(e.message, true);
  } finally {
    s.preLoading = false;
    render();
  }
}
function step(n, title, body, state = "") {
  return `<section class="step ${state}"><div class="step-num" aria-hidden="true">${n}</div><div class="step-body"><h2>${title}</h2>${body}</div></section>`;
}
function training() {
  if (!s.files.length && !Number(s.profile.event_count)) return welcome();
  const f = currentFile(), o = s.preOptions;
  const classify = Boolean(s.profile.active_model);
  const pre = s.pre;
  const keys = pre?.keys || [];
  const fileStep = !s.files.length ? '<p class="dim">열린 로그가 없습니다.</p><button class="secondary" data-action="open">로그 열기</button>' : `<div class="form-row"><label>로그 파일<select id="pipeline-file">${s.files.filter((x) => !x.missing).map((x) => `<option value="${x.id}" ${x.id === s.fileId ? "selected" : ""}>${esc(x.name)}${x.processed ? " · 전처리됨" : ""}</option>`).join("")}</select></label>
    ${classify ? "" : `<label>용도<select id="pipeline-role"><option value="training" ${o.role === "training" ? "selected" : ""}>학습용</option><option value="evaluation" ${o.role === "evaluation" ? "selected" : ""}>평가용 · 학습 제외</option></select></label>`}</div>
    ${f?.processed ? `<p class="dim">이 파일은 ${date(f.processed.created, true)}에 전처리했습니다 · ${num(f.processed.count)}건</p>` : ""}`;
  const keyTable = keys.length ? `<div class="kv-table" role="table" aria-label="추출된 키"><div role="row" class="kv-head"><span>키</span><span>출처</span><span>채움</span><span>예시 값</span></div>${keys.map((k) =>
    `<div role="row"><code>${esc(k.key)}</code><span class="origin ${k.origin}">${k.origin === "original" ? "로그에 있음" : "생성"}</span><span>${Math.round(k.coverage * 100)}%</span><span class="examples">${k.examples.map((v) => `<code>${esc(v)}</code>`).join(" ")}</span></div>`).join("")}</div>` : "";
  const sample = pre?.rows?.find((r) => Object.keys(r.fields).length > 4) || pre?.rows?.[0];
  const preBody = s.preLoading ? '<p class="dim" role="status">파일 앞부분으로 키를 찾는 중…</p>' : pre ? `
    <p class="pre-summary">앞부분 <b>${num(pre.count)}</b>개 이벤트 · 패턴 ${num(pre.templates)}개${pre.errors ? ` · 해석 실패 ${num(pre.errors)}` : ""}${pre.undated ? ` · 날짜 없음 ${num(pre.undated)}` : ""}</p>
    ${keyTable}
    ${sample ? `<details class="mapping-details"><summary>변환 결과 예시 (JSON)</summary><pre class="json">${esc(JSON.stringify({ line: sample.line, time: sample.ts, ...sample.fields }, null, 2))}</pre></details>` : ""}
    <div class="form-row">
      ${f?.kind === "clock" ? `<label>첫 줄 날짜<input type="date" id="pre-base" value="${esc(o.base)}"></label>` : ""}
      <label>원본 시간대<select id="pre-offset">${[[540, "한국 UTC+09"], [0, "UTC"], [480, "UTC+08"], [-300, "UTC-05"], [-480, "UTC-08"]].map(([k, v]) => `<option value="${k}" ${Number(o.offset) === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
      ${classify ? "" : `<label>정답<select id="pre-label"><option value="none" ${o.label === "none" ? "selected" : ""}>없음 · 패턴을 직접 검토</option><option value="field" ${o.label === "field" ? "selected" : ""}>로그의 키에서 가져오기</option><option value="level" ${o.label === "level" ? "selected" : ""}>원본 레벨로 초안 만들기</option></select></label>
      ${o.label === "field" ? `<label>정답 키<select id="pre-label-field"><option value="">선택</option>${keys.map((k) => `<option ${o.labelField === k.key ? "selected" : ""}>${esc(k.key)}</option>`).join("")}</select></label>` : ""}`}
    </div>
    ${o.label === "field" && pre.answers && Object.keys(pre.answers).length ? `<p class="dim">앞부분 정답 분포 · ${Object.entries(pre.answers).map(([k, v]) => labels[k] + " " + v).join(" · ")}</p>` : ""}
    ${o.label === "level" ? '<p class="footnote">ERROR/WARN 같은 원본 레벨로 정답 초안을 만듭니다. 학습 전에 패턴 검토에서 고치세요.</p>' : ""}
    <button class="primary" data-action="preprocess" ${s.busy ? "disabled" : ""}>${classify ? "전처리 후 분류" : "전처리 실행"}</button>` : '<p class="dim">파일을 선택하면 키 추출 결과를 미리 보여줍니다.</p>';

  const reviewStep = `<div class="train-facts"><div><b>${num(s.profile.label_count)}</b><span>정답 이벤트</span></div><div><b>${s.overview.models.length}</b><span>모델 버전</span></div></div>
    <p class="dim">정상·경고·심각 각각 서로 다른 패턴 2개 이상이 필요합니다.</p>
    <div class="review-list">${s.patterns.slice(0, 60).map((p) => `<div class="review-row"><div><code>${esc(p.template)}</code><small>${num(p.count)}건 · ${p.event.role === "evaluation" ? "평가용" : "학습용"} · ${p.event.label ? labels[p.event.label] : "미확정"}</small></div><div>${["normal", "warning", "critical"].map((k) => `<button class="label-button ${k} ${p.event.label === k ? "chosen" : ""}" data-action="pattern-label" data-id="${p.event.id}" data-value="${k}">${labels[k]}</button>`).join("")}</div></div>`).join("") || (patternsPending() ? '<p class="dim" role="status">패턴 불러오는 중…</p>' : '<p class="dim">전처리한 로그가 없습니다.</p>')}</div>
    ${s.patterns.length > 60 ? '<p class="dim">심각도 높은 순 60개 패턴 · 나머지는 발견된 패턴에서 검토하세요.</p>' : ""}
    ${s.patterns.some((p) => p.event.filename === "store-demo.jsonl") ? '<button class="secondary small" data-action="demo-labels">샘플의 예시 정답 적용</button>' : ""}`;
  const models = s.overview.models.map((m, i) => {
    const post = m.metrics.post;
    return `<article class="model-item"><div><b>모델 ${s.overview.models.length - i}</b><code>${m.id.slice(0, 8)}</code><span class="${m.id === s.profile.active_model ? "active-tag" : "candidate-tag"}">${m.id === s.profile.active_model ? "활성" : "저장됨"}</span></div>
      <p>${date(m.created, true)} · 학습 ${Object.values(m.metrics.training_counts || {}).reduce((a, b) => a + b, 0)}패턴 · 평가 ${m.metrics.samples}건</p>
      ${post ? `<p class="dim">후처리 · 전체 로그 예상 분포 ${["critical", "warning", "normal"].map((k) => `${labels[k]} ${num(post.events[k])}`).join(" · ")} · 판단 보류 ${num(post.events.unknown)} (${(post.uncertain_ratio * 100).toFixed(1)}%)</p>` : ""}
      <div class="metric-grid">${Object.entries(m.metrics.classes || {}).map(([k, v]) => `<div><span>${labels[k]}</span><b>${v.recall === null ? "—" : Math.round(v.recall * 100) + "%"}</b><small>재현율 · 표본 ${v.support}</small></div>`).join("")}</div>
      <button class="${m.id === s.profile.active_model ? "secondary" : "primary"} small" data-action="activate" data-id="${m.id}">${m.id === s.profile.active_model ? "이 모델로 재분류" : "이 모델 적용"}</button></article>`;
  }).join("");
  const trainStep = `<button class="primary" data-action="train" ${s.busy ? "disabled" : ""}>학습 · 후처리 · 모델 생성</button>
    <div class="model-list">${models || '<p class="dim">아직 만든 모델이 없습니다.</p>'}</div>`;
  const upload = s.lastUpload || f?.processed?.id;
  if (upload && s.countsFor !== upload) {
    s.countsFor = upload;
    uploadCounts(upload).then(render, () => {});
  }
  const counts = s.uploadCounts;
  const resultStep = upload ? `<div class="severity-strip">${["critical", "warning", "unknown", "normal"].map((k) => `<span class="severity-control ${k}"><i></i>${labels[k]} <b>${num(counts?.[k])}</b></span>`).join("")}</div>
      <button class="primary" data-action="show-results">심각한 로그부터 보기</button>` : '<p class="dim">전처리 후 활성 모델로 자동 분류합니다.</p>';
  const jobs = `<section class="card"><div class="section-title"><h3>작업 기록</h3></div>${s.overview.jobs.map((j) => `<div class="job-row"><span>${{ upload: "전처리", training: "학습", analysis: "분류" }[j.kind]}</span><b class="${j.status === "failed" ? "error-text" : ""}">${jobStatus(j)}</b><span>${esc(j.error || (j.result ? JSON.parse(j.result).message || "완료" : ""))}</span></div>`).join("") || '<p class="padded dim">작업 기록 없음</p>'}</section>`;
  const mode = `<p class="mode-line">${classify ? `활성 모델 <code>${s.profile.active_model.slice(0, 8)}</code>로 새 로그를 분류합니다.` : "아직 모델이 없습니다. 정답이 있는 로그로 첫 모델을 만듭니다."}</p>`;
  if (classify)
    return mode + step(1, "로그 선택", fileStep) + step(2, "전처리 · 키 추출", preBody) + step(3, "분류 · 심각도 분석", resultStep)
      + `<details class="retrain" id="retrain" ${retrainOpen ? "open" : ""}><summary>정답 수정 · 재학습</summary>${step("A", "정답 검토", reviewStep)}${step("B", "학습 · 후처리 · 모델 생성", trainStep)}</details>` + jobs;
  return mode + step(1, "로그 선택", fileStep) + step(2, "전처리 · 키 추출 · 정답", preBody) + step(3, "정답 검토", reviewStep) + step(4, "학습 · 후처리 · 모델 생성", trainStep) + jobs;
}

/* ---------- processed events: model results ---------- */
function stats() {
  const severityOptions = [["", "전체"], ...Object.entries(labels)];
  return `<div class="severity-strip" role="group" aria-label="심각도 필터">${severityOptions.map(([key, label]) => {
    const count = key ? s.result.counts[key] || 0 : s.result.total;
    return `<button type="button" class="severity-control ${key}" data-action="severity" data-value="${key}" aria-pressed="${(s.query.severity || "") === key}">${key ? "<i></i>" : ""}${label}${(!s.query.severity || key === s.query.severity) && key ? ` <b>${count.toLocaleString()}</b>` : ""}</button>`;
  }).join("")}<label class="inline-check"><input type="checkbox" id="severity-sort" ${s.query.sort === "severity" ? "checked" : ""}> 심각한 로그 먼저</label></div>`;
}
function chart() {
  const all = s.result.buckets;
  if (!all.length) return "";
  const stride = Math.max(1, Math.ceil(all.length / 70)), bs = [];
  for (let i = 0; i < all.length; i += stride) {
    const a = all.slice(i, i + stride);
    bs.push({ time: a[0].time, last: a.at(-1).time, ...Object.fromEntries(Object.keys(labels).map((k) => [k, a.reduce((n, b) => n + (b[k] || 0), 0)])) });
  }
  const max = Math.max(...bs.map((b) => Object.keys(labels).reduce((n, k) => n + b[k], 0)), 1);
  return `<section class="card chart-card"><div class="chart">${bs.map((b) => `<button class="chart-bar" data-action="bucket" data-start="${b.time}:00Z" data-end="${b.last}:00Z" title="${date(b.time + ":00Z")}">${["normal", "unknown", "warning", "critical"].map((k) => `<i class="${k}" style="height:${(b[k] / max) * 100}%"></i>`).join("")}</button>`).join("")}</div><div class="chart-times"><span>${date(all[0].time + ":00Z", true)}</span><span>${date(all.at(-1).time + ":00Z", true)}</span></div></section>`;
}
let advancedFiltersOpen = false, timeFiltersOpen = false, retrainOpen = false;
const extraFields = [["path", "API 경로"], ["identity", "식별자"], ["status", "응답 코드"], ["kv", "키=값"], ["exclude", "제외 키워드"]];
function appliedFilters() {
  const values = [
    ["time", "기간", [s.query.start, s.query.end].map((v) => (v ? date(v, true) : "제한 없음")).join(" ~ "), s.query.start || s.query.end],
    ["source", "서버", s.query.source, s.query.source],
    ["upload", "파일", s.overview.uploads.find((u) => u.id === s.query.upload)?.name || "선택한 파일", s.query.upload],
    ...extraFields.map(([key, label]) => [key, label, s.query[key], s.query[key]]),
    ["template", "패턴", s.query.template, s.query.template],
  ].filter(([, , , active]) => active);
  return values.length ? `<div class="applied-filters" aria-label="적용된 필터">${values.map(([key, label, value]) =>
    `<button type="button" data-action="remove-filter" data-key="${key}" aria-label="${label} 필터 제거" title="${esc(value)}"><span>${label} · ${esc(value)}</span><span aria-hidden="true">×</span></button>`).join("")}</div>` : "";
}
function filters() {
  const rangeLabel = [s.query.start, s.query.end].filter(Boolean).map((v) => date(v, true)).join(" ~ ");
  return `<form id="filters" class="query-bar">
    <input name="q" type="search" aria-label="메시지 검색" placeholder="로그 메시지 검색" value="${esc(s.query.q || "")}">
    <details id="time-filters" ${timeFiltersOpen ? "open" : ""}><summary>${esc(rangeLabel || "전체 기간")}</summary>
      <div class="query-fields time-fields">
        <label>시작 · KST<input type="datetime-local" step="1" name="start" value="${esc(s.query.startLocal || "")}"></label>
        <label>종료 · 미포함<input type="datetime-local" step="1" name="end" value="${esc(s.query.endLocal || "")}"></label>
        <button class="secondary" type="submit">기간 적용</button>
      </div>
    </details>
    <details id="advanced-filters" ${advancedFiltersOpen ? "open" : ""}><summary>필터</summary>
      <div class="query-fields">
        <label>서버<select name="source"><option value="">전체 서버</option>${s.result.sources.map((source) => `<option ${s.query.source === source ? "selected" : ""}>${esc(source)}</option>`).join("")}</select></label>
        ${extraFields.map(([key, label]) => `<label>${label}<input name="${key}" value="${esc(s.query[key] || "")}" ${key === "kv" ? 'placeholder="예: bcompId=rsb2b"' : ""}></label>`).join("")}
        <button class="secondary" type="submit">필터 적용</button>
      </div>
    </details>
    <button class="primary" type="submit">검색</button>
    <button class="text-button" type="button" data-action="clear">초기화</button>
  </form>`;
}
function results() {
  if (!Number(s.profile.event_count)) return `<section class="empty card"><h2>분류한 로그가 없습니다</h2><p class="dim">전처리 · 학습에서 로그를 전처리하면 심각도가 매겨집니다.</p><div><button class="primary" data-action="nav" data-view="training">전처리하러 가기</button></div></section>`;
  if (!s.result) return '<p class="dim" role="status">분류 결과를 불러오는 중…</p>';
  const r = s.result;
  return `<div class="explorer-tools">${filters()}${appliedFilters()}${stats()}${chart()}</div><div class="explorer-layout ${s.selected ? "has-detail" : ""}"><section class="card log-table"><div class="table-scroll"><table><thead><tr><th>시각 · KST</th><th>심각도 / 원본</th><th>메시지</th><th>서버</th></tr></thead><tbody>${r.rows.map((e) => `<tr tabindex="0" data-severity="${e.severity}" data-action="select" data-id="${e.id}" class="${s.selected?.id === e.id ? "selected" : ""}"><td class="mono">${esc(eventTime(e))}<small>${e.ts ? new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Seoul" }).format(new Date(e.ts)) : e.clock ? "날짜 없음" : ""}</small></td><td>${badge(e.severity)}<small>${esc(e.level || "—")}${e.label ? " · 검토 완료" : ""}</small></td><td><div class="message-cell">${highlight(e.message, s.query.q)}</div><small>${esc([e.method, e.path, e.user ? "user:" + e.user : ""].filter(Boolean).join(" "))}</small></td><td><span class="source-tag">${esc(e.source)}</span></td></tr>`).join("") || '<tr><td colspan="4" class="no-results">조건에 맞는 로그가 없습니다.</td></tr>'}</tbody></table></div><div class="pagination"><span>${s.resultLoading ? '<span class="dim" role="status">갱신 중… </span>' : ""}${r.total ? s.offset + 1 : 0}–${Math.min(s.offset + 60, r.total)} / ${r.total.toLocaleString()}개 로그</span><div><button class="secondary small" data-action="page" data-dir="-1" ${s.offset === 0 ? "disabled" : ""}>이전</button><button class="secondary small" data-action="page" data-dir="1" ${s.offset + 60 >= r.total ? "disabled" : ""}>다음</button></div></div></section>${s.selected ? detail() : ""}</div>`;
}
function detail() {
  const e = s.selected;
  const kv = Object.entries(e.fields || {}).filter(([k]) => k !== "message" && k !== "detail");
  return `<aside class="detail" data-event="${e.id}" aria-label="로그 상세"><div class="section-title"><h3>로그 상세</h3><button class="icon-button" data-action="close-detail" aria-label="상세 닫기">×</button></div><div class="detail-content">${badge(e.severity)}<p class="reason">${esc(e.reason)}</p>${e.score !== null && e.score !== undefined ? `<span class="dim">모델 점수 ${Number(e.score).toFixed(3)} · 확률 보정 전</span>` : ""}<dl>${[
    ["시각", eventTime(e, true)], ["파일", e.filename + " : " + e.line], ["사용자", e.user], ["세션", e.session], ["IP", e.ip],
    ["API", [e.method, e.path].filter(Boolean).join(" ")], ["응답", e.status],
  ].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v || "—")}</dd></div>`).join("")}</dl>
  ${kv.length ? `<h4>추출된 키</h4><dl class="kv">${kv.map(([k, v]) => `<div><dt>${esc(k)}${e.origins?.[k] === "original" ? "" : ' <small class="dim">생성</small>'}</dt><dd>${esc(v === "" ? "(빈 값)" : v)}</dd></div>`).join("")}</dl>` : ""}
  <h4>원본 로그</h4><pre>${esc(e.raw)}</pre><h4>정답</h4><div class="label-buttons">${["normal", "warning", "critical"].map((k) => `<button class="label-button ${k} ${e.label === k ? "chosen" : ""}" data-action="label" data-value="${k}" data-id="${e.id}">${labels[k]}</button>`).join("")}</div><label class="check-label"><input id="label-scope" type="checkbox"> 같은 패턴 전체에 적용</label>${e.label ? `<button class="text-button" data-action="label" data-id="${e.id}" data-value="">정답 해제</button>` : ""}<h4>앞뒤 문맥 · 같은 파일</h4><div class="context">${s.context.map((c) => `<div class="${c.id === e.id ? "current" : ""}"><span>${date(c.ts)}</span><p>${esc(c.message)}</p></div>`).join("")}</div></div></aside>`;
}
const patternsPending = () => s.patternsLoading && !s.patternsReady;
function incidents() {
  if (!Number(s.profile.event_count)) return results();
  if (patternsPending()) return '<p class="dim padded" role="status">패턴 불러오는 중… 처음 한 번은 몇 초 걸릴 수 있습니다.</p>';
  return `<section class="pattern-list" aria-label="발견된 패턴">${s.patterns.map((p) =>
    `<article class="pattern-row"><div>${badge(p.severity)}</div><div class="pattern-description"><h2>${esc(p.template)}</h2><p>${esc(p.event.reason)}</p><span class="dim">${date(p.first, true)} ~ ${date(p.last, true)} · 검토 ${p.reviewed}/${p.count}</span></div><strong>${p.count.toLocaleString()}건</strong><div class="pattern-actions"><button class="secondary small" data-action="pattern" data-id="${p.event.id}">관련 로그</button><button class="text-button" data-action="select" data-id="${p.event.id}">분류 검토</button></div></article>`).join("") || '<p class="empty">발견된 패턴이 없습니다.</p>'}</section>`;
}

/* ---------- data loading ---------- */
async function refresh() {
  if (!s.profile) return render();
  const rev = ++refreshRev, id = s.profile.id;
  const needEvents = s.view === "results";
  const needPatterns = ["incidents", "training"].includes(s.view) && Number(s.profile.event_count);
  const q = new URLSearchParams(Object.fromEntries(Object.entries(s.query).filter(([k, v]) => v && !k.endsWith("Local"))));
  q.set("offset", s.offset);
  // Events and patterns can take seconds on big profiles: show the screen first and fill them in when they arrive.
  const slow = Promise.all([
    needEvents ? api(ep("events") + "?" + q) : Promise.resolve(s.result),
    needPatterns ? api(ep("patterns")) : Promise.resolve(s.patterns),
  ]);
  slow.catch(() => {});
  if (needEvents) s.resultLoading = true;
  if (needPatterns) s.patternsLoading = true;
  const [ps, files, o] = await Promise.all([api("profiles"), api(ep("files")), api(ep("overview"))]);
  if (rev !== refreshRev || s.profile?.id !== id) return;
  s.profiles = ps;
  s.profile = ps.find((x) => x.id === id);
  s.files = files;
  s.filesLoaded = true;
  s.overview = o;
  if (!s.files.some((f) => f.id === s.fileId)) {
    s.fileId = s.files[0]?.id || null;
    s.ov = null;
    s.hits = null;
  }
  render();
  const fileWork = (async () => {
    if (s.fileId && !currentFile()?.done && !currentFile()?.missing) await waitIndexed();
    if (rev !== refreshRev) return;
    if (s.fileId && s.view === "explorer" && !s.ov && !s.ovLoading) loadOverview();
    if (s.fileId && s.view === "flows" && !s.flow && !s.flowLoading) loadFlows();
    if (s.fileId && s.view === "training" && !s.pre && !s.preLoading) loadPreview();
  })();
  try {
    const [r, p] = await slow;
    if (rev !== refreshRev || s.profile?.id !== id) return;
    s.result = r;
    s.patterns = p || [];
    if (needPatterns) s.patternsReady = true;
    if (s.selected && r) s.selected = r.rows.find((e) => e.id === s.selected.id) || s.selected;
  } finally {
    if (rev === refreshRev) {
      s.resultLoading = s.patternsLoading = false;
      render();
    }
  }
  await fileWork;
}
let refreshRev = 0;
async function select(id) {
  const e = s.result?.rows.find((x) => x.id === id) || s.patterns.map((p) => p.event).find((x) => x.id === id);
  if (!e) return;
  const profile = s.profile.id;
  s.selected = e;
  s.context = [];
  if (s.view !== "results") {
    s.view = "results";
    if (!s.result) await refresh();
  }
  render();
  const rows = await api(ep("context") + "?event=" + id);
  if (s.profile?.id === profile && s.selected?.id === id) {
    s.context = rows;
    render();
  }
}
function modal(html) {
  $("#modal").innerHTML = `<div class="modal-content"><button class="modal-close icon-button" data-action="close-modal" aria-label="닫기">×</button>${html}</div>`;
  $("#modal h2").id = "dialog-title";
  $("#modal").showModal();
}
const RECENT = "logscope.recent";
const samePath = (p) => String(p || "").replace(/\\/g, "/").toLowerCase();
function recentPaths() {
  try {
    return JSON.parse(localStorage.getItem(RECENT)) || [];
  } catch {
    return [];
  }
}
function rememberPath(path, encoding) {
  const list = [{ path, encoding }, ...recentPaths().filter((r) => samePath(r.path) !== samePath(path))].slice(0, 8);
  try {
    localStorage.setItem(RECENT, JSON.stringify(list));
  } catch {}
}
function openDialog() {
  const open = new Set(s.files.map((f) => samePath(f.path)));
  const recent = recentPaths().filter((r) => !open.has(samePath(r.path)));
  modal(`<h2>로그 열기</h2><form id="open-form">
    <label>이 PC의 로그 파일 경로<input name="path" placeholder="C:\\logs\\catalina.out" spellcheck="false" autocomplete="off" autofocus></label>
    ${recent.length ? `<div class="recent-paths" role="group" aria-label="최근 연 파일"><span class="dim">최근 연 파일</span>${recent.map((r) => `<button type="button" class="recent-path" data-action="open-recent" data-path="${esc(r.path)}" data-encoding="${esc(r.encoding)}" title="${esc(r.path)}"><b>${esc(r.path.split(/[\\/]/).pop())}</b><span>${esc(r.path)}</span></button>`).join("")}</div>` : ""}
    <div class="form-grid"><label>인코딩<select name="encoding"><option value="utf-8-sig">UTF-8</option><option value="cp949">CP949</option></select></label></div>
    <details class="mapping-details"><summary>경로 대신 파일 선택</summary><label class="drop-zone">텍스트·JSONL · 최대 2GiB · 데이터 폴더에 한 번 복사합니다<input id="open-file" name="file" type="file"></label></details>
    <div class="modal-actions"><button type="submit" class="primary">열기</button></div></form>`);
}
async function openFile(form) {
  const data = new FormData(form);
  const path = String(data.get("path") || "").trim().replace(/^"|"$/g, "");
  const file = form.querySelector("#open-file").files[0];
  const encoding = data.get("encoding");
  let info;
  const submit = form.querySelector("[type=submit]");
  submit.disabled = true;
  try {
    if (path) {
      info = await api(ep("open"), { path, encoding });
      rememberPath(path, encoding);
    }
    else if (file) {
      if (file.size > 2 * 1024 ** 3) throw Error("최대 2GiB까지 지원합니다.");
      submit.textContent = "파일 복사 중…";
      const response = await fetch("/api/" + ep("open-stream"), {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-Upload-Metadata": JSON.stringify({ name: file.name, encoding }).replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) },
        body: file,
      });
      info = await response.json();
      if (!response.ok) throw Error(info.error || "파일을 열지 못했습니다.");
    } else throw Error("파일 경로를 입력하거나 파일을 선택하세요.");
  } finally {
    submit.disabled = false;
    submit.textContent = "열기";
  }
  $("#modal").close();
  s.files = [info, ...s.files.filter((f) => f.id !== info.id)];
  if (s.view !== "flows" && s.view !== "training") s.view = "explorer";
  await selectFile(info.id);
}
async function job(path, body) {
  const id = s.profile.id;
  const result = path === "upload-stream" ? null : await api(ep(path), body);
  toast("백그라운드 작업을 시작했습니다.");
  for (;;) {
    await new Promise((r) => setTimeout(r, 700));
    const overview = await api("profiles/" + id + "/overview");
    const j = overview.jobs.find((x) => x.id === result.job);
    if (!j) throw Error("작업 상태를 찾지 못했습니다.");
    if (s.profile.id === id) {
      s.overview = overview;
      if (j.status === "succeeded" || j.status === "failed") await refresh();
      else render();
    }
    if (j.status === "failed") throw Error(j.error);
    if (j.status === "succeeded") {
      const r = JSON.parse(j.result);
      toast(r.message || "처리가 완료되었습니다.");
      return r;
    }
  }
}
async function demo() {
  if (!s.profile) {
    const p = await api("profiles", { name: "스토어 · 샘플" });
    s.profiles = await api("profiles");
    s.profile = s.profiles.find((v) => v.id === p.id);
  }
  const sample = await fetch("/demo.json").then((r) => r.json());
  const bytes = new TextEncoder().encode(sample.events.map((e) => JSON.stringify(e)).join("\n"));
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  s.view = "results";
  await job("upload", { content: btoa(binary), name: "store-demo.jsonl", source: "store-api-01", role: "training", config: config() });
}
async function demoLabels() {
  const sample = await fetch("/demo.json").then((r) => r.json()), examples = new Map(sample.examples.map((e) => [e.message, e.label]));
  let n = 0;
  for (const p of s.patterns) {
    if (p.event.filename !== "store-demo.jsonl" || !examples.has(p.event.message)) continue;
    await api(ep("label"), { event: p.event.id, label: examples.get(p.event.message), scope: "template" });
    n++;
  }
  if (!n) throw Error("샘플 로그를 먼저 불러오세요.");
  toast(n + "개 샘플 패턴에 예시 정답을 적용했습니다.");
  await refresh();
}
async function uploadCounts(upload) {
  s.uploadCounts = null;
  const r = await api(ep("events") + "?limit=1&upload=" + upload);
  if (s.countsFor === upload) s.uploadCounts = r.counts;
}

/* ---------- events ---------- */
function resetProfileState() {
  Object.assign(s, { vrange: null, query: { sort: "severity" }, offset: 0, selected: null, context: [], patterns: [], patternsReady: false, filesLoaded: false, result: null, files: [], fileId: null, ov: null, hits: null, flow: null, pre: null, sel: null, lastUpload: null, uploadCounts: null, countsFor: null });
  vcache.clear();
}
app.addEventListener("click", async (event) => {
  const b = event.target.closest("[data-action]");
  const row = event.target.closest(".v-row");
  if (row && !b) {
    // Dragging to copy part of a line must not be undone by a re-render.
    if (String(window.getSelection())) return;
    selectLine(Number(row.dataset.line));
    $("#viewer")?.focus({ preventScroll: true });
    return;
  }
  if (!b || b.disabled) return;
  const a = b.dataset.action;
  try {
    if (a === "close-modal") return $("#modal").close();
    if (a === "new-profile") {
      if (s.busy) throw Error("진행 중인 작업이 끝난 뒤 프로필을 만드세요.");
      return modal('<h2>분석 프로필 만들기</h2><p class="dim">같은 서비스의 여러 서버 로그는 하나의 프로필로 관리하세요.</p><form id="profile-form"><label>프로필 이름<input name="name" placeholder="예: B2B 커머스" maxlength="80" required autofocus></label><button class="primary wide">프로필 만들기</button></form>');
    }
    if (a === "manage-profile") {
      const running = s.overview.jobs.some((j) => ["queued", "running"].includes(j.status));
      return modal(`<h2>프로필 삭제</h2><p><strong>${esc(s.profile.name)}</strong></p><p class="dim">전처리한 로그 ${num(s.profile.event_count)}개, 정답 ${num(s.profile.label_count)}개, 모델 ${s.overview.models.length}개와 열린 파일 목록을 함께 삭제합니다. 원본 로그 파일은 지우지 않습니다. 삭제한 데이터는 복구할 수 없습니다.</p>${running ? '<p class="dim">실행 중인 작업이 끝난 뒤 삭제할 수 있습니다.</p>' : ""}<div class="modal-actions"><button class="secondary" data-action="close-modal">취소</button><button class="danger-button" data-action="delete-profile" ${running || s.busy ? "disabled" : ""}>프로필 삭제</button></div>`);
    }
    if (a === "delete-profile") {
      b.disabled = true;
      try {
        await api(ep("delete"), {});
      } catch (error) {
        b.disabled = false;
        throw error;
      }
      s.profiles = await api("profiles");
      s.profile = s.profiles[0] || null;
      resetProfileState();
      s.view = "explorer";
      $("#modal").close();
      await refresh();
      return toast("프로필을 삭제했습니다.");
    }
    if (a === "help")
      return modal('<h2>사용 순서</h2><ol class="help-list"><li><b>로그 열기</b> — 경로를 넣으면 가져오기 없이 바로 열립니다.</li><li><b>로그 탐색기</b> — 기간을 정하고 검색합니다. 심각·경고를 누르면 문제 로그만 봅니다.</li><li><b>API 호출 흐름</b> — 사용자별로 어떤 API 다음에 무엇을 호출했는지 봅니다.</li><li><b>전처리 · 학습</b> — 로그를 키-값으로 바꾸고 정답을 정해 모델을 만듭니다. 모델이 있으면 새 로그를 전처리하며 바로 분류합니다.</li><li><b>분류 결과</b> — 모델이 매긴 심각도 순으로 확인합니다.</li></ol><p class="dim">개인용 로컬 앱입니다. 기본 규칙과 모델 결과는 실제 장애 영향도와 다를 수 있습니다.</p>');
    if (a === "open") {
      if (!s.profile) throw Error("먼저 프로필을 만드세요.");
      return openDialog();
    }
    if (a === "file") {
      if (b.dataset.id !== s.fileId) await selectFile(b.dataset.id);
      return;
    }
    if (a === "close-file") {
      await api(ep("close-file"), { file: b.dataset.id });
      s.files = s.files.filter((f) => f.id !== b.dataset.id);
      if (s.fileId === b.dataset.id) {
        if (s.files[0]) await selectFile(s.files[0].id);
        else {
          s.fileId = null;
          render();
        }
      } else render();
      return;
    }
    if (a === "file-severity") {
      const k = b.dataset.value;
      s.severities = s.severities.includes(k) ? s.severities.filter((x) => x !== k) : [...s.severities, k];
      return runSearch();
    }
    if (a === "file-reset") {
      clean();
      s.range = { start: "", end: "" };
      s.q = "";
      s.regex = false;
      s.severities = [];
      s.hits = null;
      s.focusGroup = null;
      return applyFileQuery();
    }
    if (a === "t-bar") {
      clean();
      s.range = { start: b.dataset.start.slice(0, 19), end: b.dataset.end.slice(0, 19) };
      return applyFileQuery();
    }
    if (a === "problem") {
      const g = s.ov.groups[Number(b.dataset.index)];
      s.focusGroup = g.pattern;
      s.hits = { hits: g.lines, total: g.count, capped: g.count > g.lines.length, label: labels[g.severity] + " 패턴" };
      s.sel = g.lines[0];
      vScrollTo = 0;
      return render();
    }
    if (a === "hit") {
      const list = s.hits.hits;
      if (!list.length) return;
      const i = list.indexOf(s.sel);
      const next = i < 0 ? 0 : (i + Number(b.dataset.dir) + list.length) % list.length;
      return jumpTo(list[next]);
    }
    if (a === "clear-hits" || a === "line-context") {
      if (a === "clear-hits") clean();
      const line = s.sel;
      s.hits = null;
      s.focusGroup = null;
      if (a === "clear-hits") {
        s.q = "";
        s.severities = [];
      }
      if (line !== null) return jumpTo(line);
      return render();
    }
    if (a === "line-close") {
      s.sel = null;
      render();
      return $("#viewer")?.focus({ preventScroll: true });
    }
    if (a === "line-copy") {
      const row = vcache.get(s.sel);
      if (!row) throw Error("줄을 불러온 뒤 다시 시도하세요.");
      await navigator.clipboard.writeText(row.text);
      return toast(num(s.sel + 1) + "행을 복사했습니다.");
    }
    if (a === "open-recent") {
      const form = $("#open-form");
      form.path.value = b.dataset.path;
      form.encoding.value = b.dataset.encoding || "utf-8-sig";
      return openFile(form);
    }
    if (a === "goto-line") {
      clean();
      const line = Number(b.dataset.line);
      s.view = "explorer";
      s.hits = null;
      s.q = "";
      s.severities = [];
      const [lo, hi] = vRange();
      if (line < lo || line >= hi) {
        s.range = { start: "", end: "" };
        s.vrange = null;
        loadOverview();
      }
      return jumpTo(line);
    }
    if (a === "preprocess") {
      if (s.busy) return;
      s.busy = true;
      render();
      try {
        const o = s.preOptions;
        const r = await job("preprocess-file", {
          file: s.fileId, role: o.role, source: currentFile()?.name || "server-1",
          config: { ...config(), offset: Number(o.offset), base_date: o.base || null },
          label: { mode: s.profile.active_model ? "none" : o.label, field: o.labelField },
        });
        if (r.upload) {
          s.lastUpload = r.upload;
          s.countsFor = r.upload;
          await uploadCounts(r.upload);
        }
        if (r.duplicate) toast("이미 전처리한 파일입니다. 기존 결과를 사용합니다.");
        s.files = await api(ep("files"));
      } finally {
        s.busy = false;
        render();
      }
      return;
    }
    if (a === "show-results") {
      s.view = "results";
      s.query = { sort: "severity", upload: s.lastUpload || currentFile()?.processed?.id };
      s.offset = 0;
      return refresh();
    }
    if (a === "nav") {
      s.view = b.dataset.view;
      s.selected = null;
      render();
      return refresh();
    }
    if (a === "select") return select(b.dataset.id);
    if (a === "close-detail") {
      s.selected = null;
      return render();
    }
    if (a === "refresh") {
      s.ov = null;
      vcache.clear();
      if (s.view === "flows") s.flow = null;
      return refresh();
    }
    if (a === "remove-filter") {
      clean();
      const key = b.dataset.key;
      for (const name of key === "time" ? ["start", "end", "startLocal", "endLocal"] : [key]) delete s.query[name];
      s.offset = 0;
      return refresh();
    }
    if (a === "clear") {
      clean();
      s.query = { sort: "severity" };
      s.offset = 0;
      s.selected = null;
      return refresh();
    }
    if (a === "severity") {
      s.query.severity = s.query.severity === b.dataset.value ? "" : b.dataset.value;
      s.offset = 0;
      return refresh();
    }
    if (a === "bucket") {
      clean();
      s.query.start = b.dataset.start;
      s.query.end = new Date(new Date(b.dataset.end).getTime() + 60000).toISOString();
      const local = (t) => new Date(new Date(t).getTime() + 32400000).toISOString().slice(0, 19);
      s.query.startLocal = local(s.query.start);
      s.query.endLocal = local(s.query.end);
      s.offset = 0;
      return refresh();
    }
    if (a === "page") {
      s.offset = Math.max(0, s.offset + Number(b.dataset.dir) * 60);
      return refresh();
    }
    if (a === "pattern") {
      s.query = { sort: "severity", template: s.patterns.find((p) => p.event.id === b.dataset.id).template };
      s.view = "results";
      s.offset = 0;
      s.selected = null;
      return refresh();
    }
    if (a === "label" || a === "pattern-label") {
      await api(ep("label"), { event: b.dataset.id, label: b.dataset.value || null, scope: a === "pattern-label" || $("#label-scope")?.checked ? "template" : "event" });
      toast("정답을 저장했습니다. 재학습하면 모델에 반영됩니다.");
      return refresh();
    }
    if (["train", "activate", "demo", "demo-labels"].includes(a)) {
      if (s.busy) throw Error("진행 중인 작업을 먼저 완료하세요.");
      s.busy = true;
      b.disabled = true;
      try {
        if (a === "train") await job("train", {});
        if (a === "activate") await job("activate", { model: b.dataset.id });
        if (a === "demo") await demo();
        if (a === "demo-labels") await demoLabels();
      } finally {
        s.busy = false;
        render();
      }
    }
  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  form.querySelectorAll("[data-dirty]").forEach((el) => delete el.dataset.dirty);
  try {
    if (form.id === "profile-form") {
      const p = await api("profiles", { name: new FormData(form).get("name") });
      s.profiles = await api("profiles");
      s.profile = s.profiles.find((v) => v.id === p.id);
      resetProfileState();
      $("#modal").close();
      await refresh();
      toast("분석 프로필을 만들었습니다. 로그를 열어 보세요.");
    }
    if (form.id === "open-form") await openFile(form);
    if (form.id === "file-query" || form.id === "flow-query") {
      const f = new FormData(form);
      const start = f.get("start") || "", end = f.get("end") || "";
      const first = (currentFile()?.first || "").slice(0, 19);
      if (start && end && start >= end) throw Error("종료 시각은 시작 시각보다 뒤여야 합니다.");
      s.range = { start: start === first ? "" : start, end };
      if (form.id === "flow-query") {
        s.flow = null;
        return loadFlows(f.get("identity") || s.identity);
      }
      s.q = String(f.get("q") || "").trim();
      s.regex = f.get("regex") === "on";
      await applyFileQuery();
    }
    if (form.id === "goto") {
      const line = Number(new FormData(form).get("line")) - 1;
      if (!(line >= 0)) throw Error("줄 번호를 입력하세요.");
      const [lo, hi] = vRange();
      if (line < lo || line >= hi) throw Error(`이 기간은 ${num(lo + 1)}~${num(hi)}행입니다.`);
      jumpTo(line);
    }
    if (form.id === "filters") {
      const f = new FormData(form);
      const query = Object.fromEntries([...f].filter(([, v]) => v));
      for (const k of ["severity", "template", "sort", "upload"]) if (s.query[k]) query[k] = s.query[k];
      for (const k of ["start", "end"])
        if (f.get(k)) {
          query[k + "Local"] = f.get(k);
          query[k] = new Date(f.get(k) + "+09:00").toISOString();
        }
      if (query.start && query.end && query.start >= query.end) throw Error("종료 시각은 시작 시각보다 뒤여야 합니다.");
      s.query = query;
      timeFiltersOpen = advancedFiltersOpen = false;
      s.offset = 0;
      s.selected = null;
      await refresh();
    }
  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("change", async (event) => {
  const t = event.target;
  try {
    if (t.id === "profile") {
      if (s.busy) {
        t.value = s.profile.id;
        throw Error("작업 완료 후 프로필을 바꾸세요.");
      }
      s.profile = s.profiles.find((p) => p.id === t.value);
      resetProfileState();
      await refresh();
    }
    if (t.id === "base-date") {
      clean();
      s.base = t.value;
      s.files = s.files.map((f) => f);
      const info = await fileApi("state", { start: "", end: "" });
      s.files = s.files.map((x) => (x.id === info.id ? info : x));
      s.range = { start: "", end: "" };
      await applyFileQuery();
    }
    if (t.id === "severity-sort") {
      s.query.sort = t.checked ? "severity" : "";
      s.offset = 0;
      await refresh();
    }
    if (t.id === "pipeline-file") await selectFile(t.value);
    if (t.id === "pipeline-role") s.preOptions.role = t.value;
    if (t.id === "pre-base" || t.id === "pre-offset") {
      s.preOptions[t.id === "pre-base" ? "base" : "offset"] = t.value;
      await loadPreview();
    }
    if (t.id === "pre-label") {
      s.preOptions.label = t.value;
      if (t.value !== "field") s.preOptions.labelField = "";
      if (t.value === "field") render();
      else await loadPreview();
    }
    if (t.id === "pre-label-field") {
      s.preOptions.labelField = t.value;
      await loadPreview();
    }
  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("toggle", (event) => {
  if (event.target.id === "advanced-filters" && event.target.isConnected) advancedFiltersOpen = event.target.open;
  if (event.target.id === "time-filters" && event.target.isConnected) timeFiltersOpen = event.target.open;
  if (event.target.id === "retrain" && event.target.isConnected) retrainOpen = event.target.open;
}, true);
app.addEventListener("input", (e) => {
  if (e.target.form?.id && e.target.name) e.target.dataset.dirty = "1";
});
app.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.matches("tr[data-action]")) e.target.click();
  if (e.target.id !== "viewer") return;
  if (s.hits && (e.key === "n" || e.key === "N")) {
    e.preventDefault();
    app.querySelector(`[data-action="hit"][data-dir="${e.key === "n" ? 1 : -1}"]`)?.click();
  }
  const step = { ArrowDown: 1, ArrowUp: -1, j: 1, k: -1 }[e.key];
  if (step) {
    e.preventDefault();
    moveSelection(step);
  }
  if (e.key === "Escape" && s.sel !== null) {
    e.preventDefault();
    s.sel = null;
    render();
  }
});
// "/" jumps to the search box from anywhere outside a text field, like most log viewers.
document.addEventListener("keydown", (e) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || $("#modal")?.open) return;
  if (e.target.closest?.("input, textarea, select, [contenteditable]")) return;
  const box = app.querySelector('#file-query [name="q"], #filters [name="q"]');
  if (!box) return;
  e.preventDefault();
  box.focus();
  box.select();
});
window.addEventListener("resize", () => {
  if ($("#viewer")) mountViewer();
});
try {
  s.profiles = await api("profiles");
  s.profile = s.profiles[0] || null;
  render();
  await refresh();
} catch (e) {
  app.innerHTML = '<div class="boot"><h1>서버에 연결할 수 없습니다</h1>' + esc(e.message) + '<p><a class="secondary" href="/">다시 시도</a></p></div>';
}
