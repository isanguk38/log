const app = document.querySelector("#app"),
  $ = (v) => document.querySelector(v);
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const labels = {
  critical: "심각",
  warning: "경고",
  normal: "정상",
  unknown: "판단 보류",
};
const fields = {
  time: "시간",
  level: "레벨",
  message: "메시지",
  user: "사용자 ID",
  session: "세션 ID",
  trace: "Trace ID",
  request: "Request ID",
  ip: "IP",
  path: "API 경로",
  method: "메서드",
  status: "응답 코드",
  duration: "응답 시간",
};
const s = {
  profiles: [],
  profile: null,
  view: "explorer",
  result: null,
  overview: { models: [], jobs: [], uploads: [], runs: [] },
  patterns: [],
  flow: null,
  selected: null,
  context: [],
  query: {},
  offset: 0,
  busy: false,
};
let timer,
  revision = 0;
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
function toast(message, error = false) {
  $("#toast").textContent = message;
  $("#toast").className = "show " + (error ? "error" : "");
  clearTimeout(timer);
  timer = setTimeout(() => ($("#toast").className = ""), 6000);
}
const badge = (k) => `<span class="badge ${k}"><i></i>${labels[k] || k}</span>`;
function date(value, full = false) {
  if (!value) return "시간 미해석";
  const d = new Date(value);
  return isNaN(d)
    ? value
    : new Intl.DateTimeFormat("ko-KR", {
        timeZone: "Asia/Seoul",
        ...(full ? { month: "2-digit", day: "2-digit" } : {}),
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).format(d);
}
function eventTime(event, full = false) {
  if (event.ts) return date(event.ts, full) + (full && event.derived_time ? " · 날짜 보완" : "");
  if (event.clock) return event.clock + (full ? " · 날짜 없음" : "");
  return event.error ? "시간 해석 실패" : "시간 없음";
}
function config() {
  return s.profile
    ? JSON.parse(s.profile.config)
    : { mapping: {}, offset: 540, encoding: "utf-8-sig" };
}
const pendingFiles = new Map();
let renderedProfile, renderedView, resetTableScroll = false;
function render() {
  const oldTable = $(".table-scroll");
  const oldDetail = $(".detail");
  const sameWorkspace = renderedProfile === s.profile?.id && renderedView === s.view;
  const tableTop = sameWorkspace && !resetTableScroll ? oldTable?.scrollTop || 0 : 0;
  const tableLeft = sameWorkspace ? oldTable?.scrollLeft || 0 : 0;
  const detailTop = sameWorkspace && oldDetail && oldDetail.dataset.event === s.selected?.id ? oldDetail.scrollTop : 0;
  const focusedRow = document.activeElement?.closest("tr[data-id]")?.dataset.id;
  renderedProfile = s.profile?.id;
  renderedView = s.view;
  resetTableScroll = false;
  const names = {
    explorer: "로그 탐색기",
    incidents: "발견된 패턴",
    flows: "API 호출 흐름",
    training: "학습 센터",
  };
  const navigation = Object.entries(names).map(([key, name]) =>
    `<button data-action="nav" data-view="${key}" class="nav ${s.view === key ? "active" : ""}" ${s.view === key ? 'aria-current="page"' : ""}>${name}</button>`
  ).join("");
  app.innerHTML = `<aside class="sidebar">
    <a class="brand" href="/">LOG<span>SCOPE</span></a>
    <div class="profile-select">
      <label>분석 프로필<select id="profile" ${s.profiles.length ? "" : "disabled"}>${s.profiles.map((p) => `<option value="${p.id}" ${p.id === s.profile?.id ? "selected" : ""}>${esc(p.name)}</option>`).join("") || '<option>프로필 없음</option>'}</select></label>
      <button data-action="new-profile" class="text-button">＋ 새 프로필</button>
    </div>
    <nav aria-label="분석 메뉴">${navigation}</nav>
    <div class="sidebar-help">${s.profile ? '<button class="text-button" data-action="manage-profile">프로필 관리</button>' : ""}<button class="text-button" data-action="help">사용 안내</button></div>
  </aside>
  <main><div class="content workspace workspace-${s.view}">
    <section class="page-heading"><h1>${names[s.view]}</h1>${s.profile ? '<button class="primary" data-action="upload">＋ 로그 불러오기</button>' : ""}</section>
    ${s.profile ? statusStrip() : ""}
    ${!s.profile ? welcome() : { explorer, incidents, flows, training }[s.view]()}
  </div></main><dialog id="modal" aria-labelledby="dialog-title"></dialog>`;
  $(".table-scroll")?.scrollTo(tableLeft, tableTop);
  $(".detail")?.scrollTo(0, detailTop);
  if (focusedRow && sameWorkspace)
    [...app.querySelectorAll("tr[data-id]")].find((row) => row.dataset.id === focusedRow)?.focus({ preventScroll: true });

}
function jobStatus(job) {
  const status = { queued: "대기", running: "처리 중", succeeded: "완료", failed: "실패" }[job.status];
  const count = Number.isInteger(job.processed) ? " · " + job.processed.toLocaleString() + "건" : "";
  return (job.phase || status) + " · " + job.progress + "%" + count;
}
function statusStrip() {
  const job = s.overview.jobs.find((j) =>
    ["running", "queued"].includes(j.status),
  );
  return `<div class="status-strip"><div><span class="dim">${job ? jobStatus(job) : s.profile.active_model ? "활성 모델 " + s.profile.active_model.slice(0, 8) : "미학습 · 기본 규칙 분석"}</span><button class="text-button" data-action="refresh">새로고침</button></div></div>`;
}
function welcome() {
  const action = s.profile ? "upload" : "new-profile";
  return `<section class="empty card"><h2>${s.profile ? "불러온 로그가 없습니다" : "분석 프로필이 없습니다"}</h2><div><button class="primary" data-action="${action}">${s.profile ? "로그 불러오기" : "프로필 만들기"}</button><button class="secondary" data-action="demo">샘플 로그 열기</button></div></section>`;

}
function stats() {
  const severityOptions = [["", "전체"], ...Object.entries(labels)];
  return `<div class="severity-strip" role="group" aria-label="심각도 필터">${severityOptions.map(([key, label]) => {
    const count = key ? s.result.counts[key] || 0 : s.result.total;
    return `<button type="button" class="severity-control ${key}" data-action="severity" data-value="${key}" aria-pressed="${(s.query.severity || "") === key}">${key ? "<i></i>" : ""}${label}${(!s.query.severity || key === s.query.severity) && key ? ` <b>${count.toLocaleString()}</b>` : ""}</button>`;
  }).join("")}</div>`;
}
function chart() {
  const all = s.result.buckets;
  if (!all.length) return "";
  const stride = Math.max(1, Math.ceil(all.length / 70)),
    bs = [];
  for (let i = 0; i < all.length; i += stride) {
    const a = all.slice(i, i + stride);
    bs.push({
      time: a[0].time,
      last: a.at(-1).time,
      ...Object.fromEntries(
        Object.keys(labels).map((k) => [
          k,
          a.reduce((n, b) => n + (b[k] || 0), 0),
        ]),
      ),
    });
  }
  const max = Math.max(
    ...bs.map((b) => Object.keys(labels).reduce((n, k) => n + b[k], 0)),
    1,
  );
  return `<section class="card chart-card"><div class="section-title"><h3>발생 타임라인 </h3><span class="dim">분 단위 집계</span></div><div class="chart">${bs.map((b) => `<button class="chart-bar" data-action="bucket" data-start="${b.time}:00Z" data-end="${b.last}:00Z" title="${date(b.time + ":00Z")}">${["normal", "unknown", "warning", "critical"].map((k) => `<i class="${k}" style="height:${(b[k] / max) * 100}%"></i>`).join("")}</button>`).join("")}</div><div class="chart-times"><span>${date(all[0].time + ":00Z", true)}</span><span>${date(all.at(-1).time + ":00Z", true)}</span></div></section>`;
}
let advancedFiltersOpen = false;
function highlightMessage(message) {
  const query = s.query.q;
  const index = query ? message.toLowerCase().indexOf(query.toLowerCase()) : -1;
  if (index < 0) return esc(message);
  return esc(message.slice(0, index)) + "<mark>" +
    esc(message.slice(index, index + query.length)) + "</mark>" +
    esc(message.slice(index + query.length));
}

let timeFiltersOpen = false;
const extraFields = [
  ["path", "API 경로"], ["identity", "식별자"], ["status", "응답 코드"], ["exclude", "제외 키워드"],
];
function appliedFilters() {
  const values = [
    ["time", "기간", [s.query.start, s.query.end].map((value) => value ? date(value, true) : "제한 없음").join(" ~ "), s.query.start || s.query.end],
    ["source", "서버", s.query.source, s.query.source],
    ...extraFields.map(([key, label]) => [key, label, s.query[key], s.query[key]]),
    ["template", "패턴", s.query.template, s.query.template],
  ].filter(([, , , active]) => active);
  return values.length ? `<div class="applied-filters" aria-label="적용된 필터">${values.map(([key, label, value]) =>
    `<button type="button" data-action="remove-filter" data-key="${key}" aria-label="${label} 필터 제거" title="${esc(value)}"><span>${label} · ${esc(value)}</span><span aria-hidden="true">×</span></button>`
  ).join("")}</div>` : "";
}

function filters() {
  const rangeLabel = [s.query.start, s.query.end].filter(Boolean).map((value) => date(value, true)).join(" ~ ");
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
        ${extraFields.map(([key, label]) => `<label>${label}<input name="${key}" value="${esc(s.query[key] || "")}"></label>`).join("")}
        <button class="secondary" type="submit">필터 적용</button>
      </div>
    </details>
    <button class="primary" type="submit">검색</button>
    <button class="text-button" type="button" data-action="clear">초기화</button>
  </form>`;
}
function explorer() {
  if (!Number(s.profile.event_count)) return welcome();
  if (!s.result) return '<p class="dim" role="status">로그를 불러오는 중…</p>';
  const r = s.result;
  return `<div class="explorer-tools">${filters()}${appliedFilters()}${stats()}${chart()}</div><div class="explorer-layout ${s.selected ? "has-detail" : ""}"><section class="card log-table"><div class="table-scroll"><table><thead><tr><th>시각 · KST</th><th>심각도 / 원본</th><th>메시지</th><th>서버</th></tr></thead><tbody>${r.rows.map((e) => `<tr tabindex="0" data-severity="${e.severity}" data-action="select" data-id="${e.id}" class="${s.selected?.id === e.id ? "selected" : ""}"><td class="mono">${esc(eventTime(e))}<small>${e.ts ? new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Seoul" }).format(new Date(e.ts)) + (e.derived_time ? " · 보완" : "") : e.clock ? "날짜 없음" : ""}</small></td><td>${badge(e.severity)}<small>${esc(e.level || "—")}${e.label ? " · 검토 완료" : ""}</small></td><td><div class="message-cell">${highlightMessage(e.message)}</div><small>${esc([e.method, e.path, e.user ? "user:" + e.user : ""].filter(Boolean).join(" "))}</small></td><td><span class="source-tag">${esc(e.source)}</span></td></tr>`).join("") || '<tr><td colspan="4" class="no-results">조건에 맞는 로그가 없습니다.</td></tr>'}</tbody></table></div><div class="pagination"><span>${r.total ? s.offset + 1 : 0}–${Math.min(s.offset + 60, r.total)} / ${r.total.toLocaleString()}개 로그</span><div><button class="secondary small" data-action="page" data-dir="-1" ${s.offset === 0 ? "disabled" : ""}>이전</button><button class="secondary small" data-action="page" data-dir="1" ${s.offset + 60 >= r.total ? "disabled" : ""}>다음</button></div></div></section>${s.selected ? detail() : ""}</div>`;
}
function detail() {
  const e = s.selected;
  return `<aside class="detail" data-event="${e.id}" aria-label="로그 상세"><div class="section-title"><h3>로그 상세</h3><button class="icon-button" data-action="close-detail" aria-label="상세 닫기">×</button></div><div class="detail-content">${badge(e.severity)}<p class="reason">${esc(e.reason)}</p>${e.score !== null ? `<span class="dim">모델 점수 ${Number(e.score).toFixed(3)} · 확률 보정 전</span>` : ""}<dl>${[
    ["시각", eventTime(e, true)],
    ["파일", e.filename + " : " + e.line],
    ["사용자", e.user],
    ["세션", e.session],
    ["Trace", e.trace],
    ["Request", e.request],
    ["IP", e.ip],
    ["API", e.method + " " + e.path],
    ["응답", e.status],
    ["소요시간", e.duration ? e.duration + " (원본 단위)" : ""],
  ]
    .map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v || "—")}</dd></div>`)
    .join(
      "",
    )}</dl><h4>원본 로그</h4><pre>${esc(e.raw)}</pre><h4>검토 정답</h4><p class="dim">정답은 예측과 별도로 저장합니다.</p><div class="label-buttons">${["normal", "warning", "critical"].map((k) => `<button class="label-button ${k} ${e.label === k ? "chosen" : ""}" data-action="label" data-value="${k}" data-id="${e.id}">${labels[k]}</button>`).join("")}</div><label class="check-label"><input id="label-scope" type="checkbox"> 같은 패턴 전체에 적용</label>${e.label ? `<button class="text-button" data-action="label" data-id="${e.id}" data-value="">확정 정답 해제</button>` : ""}<h4>앞뒤 문맥 · 같은 파일</h4><div class="context">${s.context.map((c) => `<div class="${c.id === e.id ? "current" : ""}"><span>${date(c.ts)}</span><p>${esc(c.message)}</p></div>`).join("")}</div></div></aside>`;
}
function incidents() {
  if (!Number(s.profile.event_count)) return welcome();
  return `<section class="pattern-list" aria-label="발견된 패턴">${s.patterns.map((pattern) =>
    `<article class="pattern-row">
      <div>${badge(pattern.severity)}</div>
      <div class="pattern-description"><h2>${esc(pattern.template)}</h2><p>${esc(pattern.event.reason)}</p><span class="dim">${date(pattern.first, true)} ~ ${date(pattern.last, true)} · 검토 ${pattern.reviewed}/${pattern.count}</span></div>
      <strong>${pattern.count.toLocaleString()}건</strong>
      <div class="pattern-actions"><button class="secondary small" data-action="pattern" data-id="${pattern.event.id}">관련 로그</button><button class="text-button" data-action="select" data-id="${pattern.event.id}">분류 검토</button></div>
    </article>`
  ).join("") || '<p class="empty">발견된 패턴이 없습니다.</p>'}</section>`;
}
function flows() {
  if (!Number(s.profile.event_count)) return welcome();
  const f = s.flow;
  return `<div class="flow-controls card"><div><h3>흐름을 연결할 식별 기준</h3><p>필드의 의미를 선택하세요. 값이 UUID라는 이유만으로 사용자라고 추정하지 않습니다.</p></div><select id="flow-identity">${[
    ["user", "사용자 ID"],
    ["session", "세션 ID"],
    ["trace", "Trace ID"],
    ["request", "Request ID"],
    ["ip", "IP 주소"],
  ]
    .map(
      ([k, v]) =>
        `<option value="${k}" ${f?.identity === k ? "selected" : ""}>${v}</option>`,
    )
    .join(
      "",
    )}</select></div><div class="info-banner">${f?.identity === "ip" ? "IP가 같아도 같은 사용자는 아닐 수 있습니다." : "시간순 인접 호출은 인과 관계를 의미하지 않습니다."} 사용자/IP 기준은 30분 비활동 시 구간을 나눕니다. 식별자·시간 누락 ${f?.missing || 0}건 제외.</div>${
    f?.groups.length
      ? `<div class="flow-summary"><b>${f.total_groups}개 흐름</b><span class="dim">최대 200개 구간 · 구간당 최대 200개 이벤트</span></div>${f.groups
          .map(
            (g) =>
              `<details class="card flow-card"><summary><span class="flow-avatar">⌘</span><div><b>${esc(g.identity)} <small>구간 ${g.part}</small></b><span>${date(g.first, true)} ~ ${date(g.last, true)}</span></div><span class="flow-count">${g.count}개 이벤트 ${g.critical ? `<em>심각 ${g.critical}</em>` : ""}</span></summary><div class="flow-chain">${
                g.events
                  .filter((e) => e.path)
                  .map(
                    (e) =>
                      `<button class="flow-node ${e.severity}" data-action="select" data-id="${e.id}"><time>${date(e.ts)}</time><b>${esc(e.method)} ${esc(e.path)}</b><span>${esc(e.status || "응답 없음")} · ${labels[e.severity]}</span></button>`,
                  )
                  .join("") || '<p class="dim">추출된 API 경로가 없습니다.</p>'
              }</div>${g.truncated ? '<p class="dim">검색에서 식별자로 전체 기록을 확인하세요.</p>' : ""}</details>`,
          )
          .join(
            "",
          )}<section class="card transitions"><div class="section-title"><h3>자주 이어지는 API</h3><span class="dim">같은 식별 구간 내 인접 호출</span></div>${f.transitions.map((t) => `<div><code>${esc(t.from)}</code><span>다음</span><code>${esc(t.to)}</code><b>${t.count}회</b></div>`).join("") || '<p class="padded dim">연속 호출이 없습니다.</p>'}</section>`
      : '<section class="card empty"><h2>이 기준으로 연결할 기록이 없습니다.</h2><p>다른 식별 기준을 선택하거나 필드 매핑을 확인하세요.</p></section>'
  }`;
}
function pendingImports() {
  const pending = pendingFiles.get(s.profile.id);
  if (!pending) return "";
  const name = pending.path ? pending.path.split(/[\\/]/).at(-1) : pending.file.name;
  const action = s.profile.active_model ? "활성 모델로 분석" : "학습용 로그 준비";
  return `<section class="card"><div class="section-title"><h3>처리 대기 파일</h3></div>
    <div class="upload-row"><b>${esc(name)}</b><button class="primary" data-action="process-file" ${s.busy ? "disabled" : ""}>${action}</button><button class="text-button" data-action="remove-pending" ${s.busy ? "disabled" : ""}>대기 목록에서 제거</button></div>
  </section>`;
}
function training() {
  return `${pendingImports()}<div class="training-grid"><section class="card train-action"><h2>모델 학습</h2><div class="train-facts"><div><b>${s.profile.label_count || 0}</b><span>확정 이벤트</span></div><div><b>${s.overview.models.length}</b><span>모델 버전</span></div></div><p class="dim">정상·경고·심각 각각 서로 다른 패턴 2개 이상 필요합니다. 평가용 파일은 학습에서 제외합니다.</p><button class="primary wide" data-action="train">모델 학습 시작</button><button class="secondary wide" data-action="demo-labels">샘플의 예시 정답 적용</button><p class="footnote">예시 정답은 store-demo.jsonl에만 적용합니다. 실제 서비스 로그는 직접 검토하세요.</p></section><section class="card"><div class="section-title"><h3>모델 버전</h3><span class="dim">${s.overview.models.length}개</span></div><div class="model-list">${
    s.overview.models
      .map(
        (m, i) =>
          `<article class="model-item"><div><b>모델 ${s.overview.models.length - i}</b><code>${m.id.slice(0, 8)}</code><span class="${m.id === s.profile.active_model ? "active-tag" : "candidate-tag"}">${m.id === s.profile.active_model ? "활성" : "저장됨"}</span></div><p>${date(m.created, true)} · 학습 ${Object.values(m.metrics.training_counts || {}).reduce((a, b) => a + b, 0)}패턴 · 평가 ${m.metrics.samples}건</p><div class="metric-grid">${Object.entries(
            m.metrics.classes || {},
          )
            .map(
              ([k, v]) =>
                `<div><span>${labels[k]}</span><b>${v.recall === null ? "—" : Math.round(v.recall * 100) + "%"}</b><small>재현율 · 표본 ${v.support}</small></div>`,
            )
            .join(
              "",
            )}</div><p class="footnote">${m.metrics.samples ? "별도 평가 파일 중 학습에 등장하지 않은 템플릿 기준입니다. 표본 구성을 확인하세요." : "독립 평가 데이터 없음 · 성능 검증 전입니다."}</p><button class="${m.id === s.profile.active_model ? "secondary" : "primary"} small" data-action="activate" data-id="${m.id}">${m.id === s.profile.active_model ? "이 모델로 재분석" : "이 버전 적용 · 재분석"}</button></article>`,
      )
      .join("") ||
    '<div class="empty compact"><span class="empty-icon">✧</span><h3>아직 학습한 모델이 없습니다.</h3><p>대표 패턴의 정답을 확인한 뒤<br>첫 모델을 만들어 보세요.</p></div>'
  }</div></section></div><section class="card review-list"><div class="section-title"><h3>대표 패턴 검토</h3><span class="dim">클릭하면 같은 패턴 전체의 정답을 지정합니다</span></div>${
    s.patterns
      .slice(0, 100)
      .map(
        (p) =>
          `<div class="review-row"><div><code>${esc(p.template)}</code><small>${p.count}건 · ${p.event.role === "evaluation" ? "평가용" : "학습용"} · ${p.event.label ? labels[p.event.label] : "미확정"}</small></div><div>${["normal", "warning", "critical"].map((k) => `<button class="label-button ${k} ${p.event.label === k ? "chosen" : ""}" data-action="pattern-label" data-id="${p.event.id}" data-value="${k}">${labels[k]}</button>`).join("")}</div></div>`,
      )
      .join("") || '<p class="padded dim">로그를 먼저 불러오세요.</p>'
  }</section><section class="card"><div class="section-title"><h3>백그라운드 작업</h3></div>${s.overview.jobs.map((j) => `<div class="job-row"><span>${{ upload: "로그 불러오기", training: "모델 학습", analysis: "재분석" }[j.kind]}</span><b class="${j.status === "failed" ? "error-text" : ""}">${jobStatus(j)}</b><span>${esc(j.error || (j.result ? JSON.parse(j.result).message || "처리가 완료되었습니다." : ""))}</span></div>`).join("") || '<p class="padded dim">작업 기록 없음</p>'}</section><section class="card"><div class="section-title"><h3>불러온 파일</h3></div>${s.overview.uploads.map((u) => `<div class="upload-row"><b>${esc(u.name)}</b><span>${esc(u.source)} · ${u.role === "evaluation" ? "평가용" : "학습용"}</span><span>${u.count}건 / 해석 실패 ${u.errors}건</span></div>`).join("") || '<p class="padded dim">파일 없음</p>'}</section>`;
}
async function refresh() {
  if (!s.profile) return render();
  const rev = ++revision,
    id = s.profile.id;
  const q = new URLSearchParams(
    Object.fromEntries(
      Object.entries(s.query).filter(([k, v]) => v && !k.endsWith("Local")),
    ),
  );
  q.set("offset", s.offset);
  const [ps, r, o, p] = await Promise.all([
    api("profiles"),
    api(ep("events") + "?" + q),
    api(ep("overview")),
    ["incidents", "training"].includes(s.view) ? api(ep("patterns")) : Promise.resolve(s.patterns),
  ]);
  if (rev !== revision || s.profile?.id !== id) return;
  s.profiles = ps;
  s.profile = ps.find((p) => p.id === id);
  s.result = r;
  s.overview = o;
  s.patterns = p;
  if (s.view === "flows")
    s.flow = await api(
      ep("flows") + "?identity=" + (s.flow?.identity || "user"),
    );
  if (rev !== revision || s.profile?.id !== id) return;
  if (s.selected)
    s.selected =
      r.rows.find((e) => e.id === s.selected.id) ||
      p.map((p) => p.event).find((e) => e.id === s.selected.id) ||
      s.selected;
  render();
}
async function select(id) {
  const e =
    s.result?.rows.find((e) => e.id === id) ||
    s.patterns.map((p) => p.event).find((e) => e.id === id) ||
    s.flow?.groups.flatMap((g) => g.events).find((e) => e.id === id);
  if (!e) return;
  const profile = s.profile.id;
  s.selected = e;
  s.context = [];
  s.view = "explorer";
  render();
  const rows = await api(ep("context") + "?event=" + id);
  if (s.profile?.id === profile && s.selected?.id === id) {
    s.context = rows;
    render();
  }
}
function modal(html) {
  $("#modal").innerHTML =
    `<div class="modal-content"><button class="modal-close icon-button" data-action="close-modal" aria-label="닫기">×</button>${html}</div>`;
  $("#modal h2").id = "dialog-title";
  $("#modal").showModal();
}
function uploadDialog() {
  const c = config();
  const importMode = "학습 센터로 보내기";
  modal(
    `<h2>로그 불러오기</h2><form id="upload-form"><div class="local-path-row"><label>이 PC의 로그 파일 경로<input id="log-path" name="path" placeholder="C:\\logs\\catalina.out" spellcheck="false"></label><button type="button" class="secondary" data-action="preview">경로 확인</button></div><details class="mapping-details"><summary>경로 대신 파일 선택</summary><label class="drop-zone">텍스트·JSONL · 최대 2GiB<input id="log-file" type="file" accept=".log,.txt,.jsonl,.json,.ndjson,.out"></label></details><div id="preview-result" aria-live="polite"></div><label id="base-date-field" hidden>첫 로그 날짜<input type="date" name="base_date"></label><div class="form-grid"><label>서버 이름<input name="source" value="server-1" required maxlength="100"></label><label>데이터 용도<select name="role"><option value="training">분석·학습용</option><option value="evaluation">독립 평가용 · 학습 제외</option></select></label><label>인코딩<select name="encoding">${[
      ["utf-8-sig", "UTF-8"],
      ["cp949", "CP949"],
      ["utf-16", "UTF-16"],
    ]
      .map(
        ([k, v]) =>
          `<option value="${k}" ${c.encoding === k ? "selected" : ""}>${v}</option>`,
      )
      .join("")}</select></label><label>원본 시간대<select name="offset">${[
      [540, "한국 UTC+09"],
      [0, "UTC"],
      [480, "UTC+08"],
      [-300, "UTC-05"],
      [-480, "UTC-08"],
    ]
      .map(
        ([k, v]) =>
          `<option value="${k}" ${c.offset === k ? "selected" : ""}>${v}</option>`,
      )
      .join(
        "",
      )}</select></label></div><details class="mapping-details"><summary>필드 매핑 수정</summary><div class="form-grid">${Object.entries(
      fields,
    )
      .map(
        ([k, v]) =>
          `<label>${v}<input name="map_${k}" value="${esc(c.mapping[k] || "")}" placeholder="미리보기 후 확인"></label>`,
      )
      .join(
        "",
      )}</div><p class="footnote">텍스트는 ISO 날짜·시간, 레벨, key=value 형식을 지원합니다. uuid 후보가 사용자 ID인지는 확인이 필요합니다.</p></details><div class="modal-actions"><button type="button" class="secondary" data-action="preview">미리보기 갱신</button><button type="submit" class="primary" id="upload-submit" disabled>${importMode}</button></div></form>`,
  );
}
const MAX_FILE_BYTES = 2 * 1024 ** 3;
const PREVIEW_BYTES = 256 * 1024;

function uploadSelection() {
  const form = new FormData($("#upload-form"));
  const file = $("#log-file").files[0];
  const path = String(form.get("path") || "").trim();
  if (!path && !file) throw Error("파일 경로를 입력하거나 파일을 선택하세요.");
  if (!path && file.size > MAX_FILE_BYTES) throw Error("최대 2GiB까지 지원합니다.");
  return {
    file,
    path,
    metadata: {
      name: file?.name,
      source: form.get("source"),
      role: form.get("role"),
      config: {
        encoding: form.get("encoding"),
        offset: Number(form.get("offset")),
        base_date: form.get("base_date") || (file?.lastModified
          ? new Date(file.lastModified + Number(form.get("offset")) * 60000).toISOString().slice(0, 10)
          : null),
        mapping: Object.fromEntries(Object.keys(fields).map((key) => [key, form.get("map_" + key)])),
      },
    },
  };
}

async function payload(suggest) {
  const { file, metadata } = uploadSelection();
  const bytes = new Uint8Array(await file.slice(0, PREVIEW_BYTES).arrayBuffer());
  let end = bytes.length;
  if (file.size > end) {
    const utf16 = metadata.config.encoding === "utf-16";
    const bigEndian = utf16 && bytes[0] === 0xfe;
    for (let index = end - (utf16 ? 2 : 1); index >= 0; index -= utf16 ? 2 : 1) {
      if (utf16 ? bytes[index + Number(bigEndian)] === 10 && bytes[index + Number(!bigEndian)] === 0 : bytes[index] === 10) {
        end = index + (utf16 ? 2 : 1);
        break;
      }
    }
  }
  let binary = "";
  for (const byte of bytes.subarray(0, end)) binary += String.fromCharCode(byte);
  return { ...metadata, content: btoa(binary), suggest, sampled: file.size > PREVIEW_BYTES };
}

let previewRevision = 0;
async function preview(detect = false) {
  const form = $("#upload-form");
  const output = $("#preview-result");
  const revision = ++previewRevision;
  const submit = $("#upload-submit");
  submit.disabled = true;
  output.textContent = "로그 형식 확인 중…";
  try {
    const selection = uploadSelection();
    const data = selection.path ? { ...selection.metadata, path: selection.path, suggest: detect } : await payload(detect);
    const result = await api(ep(selection.path ? "preview-local" : "preview"), data);
    if (!form.isConnected || revision !== previewRevision) return;
    const dateField = form.querySelector("#base-date-field");
    dateField.hidden = !result.derived && !form.elements.base_date.value;
    if (result.derived) form.elements.base_date.value = result.base_date;
    const detected = [];
    for (const [key, value] of Object.entries(result.mapping)) {
      const input = form.elements["map_" + key];
      input.value = value;
      const extracted = result.rows.some((row) => key === "time"
        ? row.ts || row.clock
        : key === "message" ? !row.error && row.message : row[key]);
      input.placeholder = extracted ? "자동 추출" : "샘플에서 감지되지 않음";
      if (value || extracted) detected.push([key, value || "자동 추출"]);
    }
    output.innerHTML =
      `<div class="preview-summary">${result.sampled || data.sampled ? "파일 앞부분 · " : ""}${result.count}개 이벤트${result.undated ? ` · 날짜 미확정 ${result.undated}개` : ""}${result.derived ? ` · 날짜 보완 ${result.derived}개` : ""}${result.errors ? ` · 해석 실패 ${result.errors}개` : ""}</div>
       <div class="detected-fields">${detected.map(([key, value]) => `<span>${fields[key]} <code>${esc(value)}</code></span>`).join("")}</div>
       <div class="preview-rows">${result.rows.map((row) => `<div><span>${esc(eventTime(row, true))} · ${esc(row.level)} ${row.user ? " · 사용자 " + esc(row.user) : ""}</span><code>${esc(row.message)}</code>${row.error ? `<b class="error-text">${esc(row.error)}</b>` : ""}</div>`).join("")}</div>`;
    if (result.derived) {
      output.insertAdjacentHTML("beforeend", '<p class="footnote">시각만 있는 줄에 첫 로그 날짜를 적용했습니다. 기본값은 파일 수정일입니다.</p>');
    }
    if (result.undated) {
      output.insertAdjacentHTML("beforeend", '<p class="footnote">날짜가 없는 로그는 전체 기간에서 검색할 수 있습니다.</p>');
    }
    if (selection.path && result.count) {
      output.insertAdjacentHTML("afterbegin", '<div class="local-path-row"><label>저장 전 파일 검색<input id="local-query" type="search" maxlength="512"></label><button type="button" class="secondary" data-action="search-local">파일 검색</button></div><div id="local-search-results" aria-live="polite"></div>');
    }
    submit.disabled = !result.count;
    if (result.errors || !result.count) {
      output.insertAdjacentHTML("beforeend", `<p class="footnote">${result.count ? "시간대나 필드 매핑을 확인하세요. 해석 실패 행도 보관됩니다." : "파일에 읽을 수 있는 로그가 없습니다."}</p>`);
    }
  } catch (error) {
    if (form.isConnected && revision === previewRevision)
      output.textContent = error.message;
  }
}
async function searchLocal() {
  const field = $("#local-query");
  const query = field.value.trim();
  const output = $("#local-search-results");
  if (!query) {
    output.textContent = "";
    field.focus();
    return;
  }
  const { path, metadata } = uploadSelection();
  const revision = ++localSearchRevision;
  output.textContent = "파일 검색 중…";
  try {
    const result = await api(ep("search-local"), { ...metadata, path, query });
    if (!output.isConnected || revision !== localSearchRevision) return;
    output.innerHTML = result.rows.length
      ? `<div class="preview-summary">${result.more ? "첫 100개 일치" : result.rows.length + "개 일치"}</div><div class="preview-rows quick-results">${result.rows.map((row) => `<div><span>${row.line}행</span><code>${esc(row.text)}</code></div>`).join("")}</div>`
      : '<p class="dim">파일에서 일치하는 줄이 없습니다.</p>';
  } catch (error) {
    if (output.isConnected && revision === localSearchRevision) output.textContent = error.message;
  }
}

let localSearchRevision = 0;
async function sendFile({ file, metadata }) {
  const response = await fetch("/api/" + ep("upload-stream"), {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      "X-Upload-Metadata": JSON.stringify(metadata).replace(/[^\x20-\x7e]/g,
        (character) => "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0")),
    },
    body: file,
  });
  const result = await response.json();
  if (!response.ok) throw Error(result.error || "파일 전송에 실패했습니다.");
  return result;
}

async function job(path, body) {
  const id = s.profile.id,
    result = path === "upload-stream" ? await sendFile(body) : await api(ep(path), body);
  toast("백그라운드 작업을 시작했습니다.");
  for (;;) {
    await new Promise((r) => setTimeout(r, 600));
    const overview = await api("profiles/" + id + "/overview");
    const j = overview.jobs.find((j) => j.id === result.job);
    if (!j) throw Error("작업 상태를 찾지 못했습니다. 학습 센터를 확인하세요.");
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
  const sample = await fetch("/demo.json").then((r) => r.json()),
    bytes = new TextEncoder().encode(
      sample.events.map((e) => JSON.stringify(e)).join("\n"),
    );
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  await job("upload", {
    content: btoa(binary),
    name: "store-demo.jsonl",
    source: "store-api-01",
    role: "training",
    config: config(),
  });
}
async function demoLabels() {
  const sample = await fetch("/demo.json").then((r) => r.json()),
    examples = new Map(sample.examples.map((e) => [e.message, e.label]));
  let n = 0;
  for (const p of s.patterns) {
    if (
      p.event.filename !== "store-demo.jsonl" ||
      !examples.has(p.event.message)
    )
      continue;
    await api(ep("label"), {
      event: p.event.id,
      label: examples.get(p.event.message),
      scope: "template",
    });
    n++;
  }
  if (!n) throw Error("샘플 로그를 먼저 불러오세요.");
  toast(n + "개 샘플 패턴에 예시 정답을 적용했습니다.");
  await refresh();
}
app.addEventListener("click", async (event) => {
  const b = event.target.closest("[data-action]");
  if (!b || b.disabled) return;
  const a = b.dataset.action;
  try {
    if (a === "close-modal") {
      $("#modal").close();
      return;
    }
    if (a === "new-profile") {
      if (s.busy) throw Error("진행 중인 작업이 끝난 뒤 프로필을 만드세요.");
      modal(
        '<span class="eyebrow cyan">NEW PROFILE</span><h2>독립된 분석 프로필 만들기</h2><p class="dim">서비스가 같다면 여러 서버의 로그를 하나의 프로필로 관리할 수 있습니다.</p><form id="profile-form"><label>프로필 이름<input name="name" placeholder="예: 스토어 API" maxlength="80" required autofocus></label><button class="primary wide">프로필 만들기</button></form>',
      );
      return;
    }
    if (a === "manage-profile") {
      const running = s.overview.jobs.some((job) => ["queued", "running"].includes(job.status));
      modal(`<h2>프로필 삭제</h2><p><strong>${esc(s.profile.name)}</strong></p>
        <p class="dim">로그 ${s.profile.event_count.toLocaleString()}개, 라벨 ${s.profile.label_count.toLocaleString()}개, 모델 ${s.overview.models.length}개와 분석 기록을 함께 삭제합니다. 삭제한 데이터는 복구할 수 없습니다.</p>
        ${running ? '<p class="dim">실행 중인 작업이 끝난 뒤 삭제할 수 있습니다.</p>' : ""}
        <div class="modal-actions"><button class="secondary" data-action="close-modal">취소</button><button class="danger-button" data-action="delete-profile" ${running || s.busy ? "disabled" : ""}>프로필 삭제</button></div>`);
      return;
    }
    if (a === "delete-profile") {
      b.disabled = true;
      try {
        await api(ep("delete"), {});
      } catch (error) {
        b.disabled = false;
        throw error;
      }
      pendingFiles.delete(s.profile.id);
      s.profiles = await api("profiles");
      s.profile = s.profiles[0] || null;
      s.selected = null;
      s.context = [];
      s.query = {};
      s.patterns = [];
      s.flow = null;
      s.overview = { jobs: [], models: [], uploads: [], runs: [] };
      s.result = null;
      s.offset = 0;
      s.view = "explorer";
      await refresh();
      toast("프로필을 삭제했습니다.");
      return;
    }
    if (a === "help") {
      modal(
        '<h2>로그 불러오기와 학습</h2><ol class="help-list"><li>프로필을 만들고 로그를 불러옵니다.</li><li>필드와 시간대 미리보기를 확인합니다.</li><li>시간·키워드로 검색하고 로그를 선택합니다.</li><li>학습 센터에서 대표 패턴의 정답을 지정합니다.</li><li>학습 후 새 모델을 적용합니다.</li></ol><p class="dim">샘플 체험: 샘플 로그 → 학습 센터 → 예시 정답 적용 → 학습 → 버전 적용.</p><p class="dim">개인용 로컬 앱입니다. 기본 규칙과 모델 결과는 실제 장애 영향도와 다를 수 있습니다. 공유 서버용 인증 기능은 아직 없습니다.</p>',
      );
      return;
    }
    if (a === "upload") {
      if (s.busy) throw Error("진행 중인 작업이 끝난 뒤 로그를 불러오세요.");
      if (!s.profile) throw Error("먼저 프로필을 만드세요.");
      uploadDialog();
      return;
    }
    if (a === "remove-pending") {
      pendingFiles.delete(s.profile.id);
      render();
      return;
    }
    if (a === "process-file") {
      if (s.busy) return;
      const profile = s.profile.id;
      const pending = pendingFiles.get(profile);
      if (!pending) return;
      s.busy = true;
      b.disabled = true;
      try {
        if (pending.path) {
          await job("import-local", { ...pending.metadata, path: pending.path });
        } else {
          toast("로그 파일을 전송하는 중입니다.");
          await job("upload-stream", pending);
        }
        pendingFiles.delete(profile);
      } finally {
        s.busy = false;
        render();
      }
      return;
    }
    if (a === "search-local") {
      await searchLocal();
      return;
    }
    if (a === "preview") {
      b.disabled = true;
      try {
        await preview(b.textContent === "경로 확인");
      } finally {
        b.disabled = false;
      }
      return;
    }
    if (a === "nav") {
      s.view = b.dataset.view;
      s.selected = null;
      await refresh();
      return;
    }
    if (a === "select") {
      await select(b.dataset.id);
      return;
    }
    if (a === "close-detail") {
      s.selected = null;
      render();
      return;
    }
    if (a === "refresh") {
      await refresh();
      return;
    }
    if (a === "remove-filter") {
      const key = b.dataset.key;
      for (const name of key === "time" ? ["start", "end", "startLocal", "endLocal"] : [key])
        delete s.query[name];
      s.offset = 0;
      resetTableScroll = true;
      await refresh();
      return;
    }
    if (a === "clear") {
      resetTableScroll = true;
      s.query = {};
      s.offset = 0;
      s.selected = null;
      await refresh();
      return;
    }
    if (a === "severity") {
      resetTableScroll = true;
      s.query.severity = s.query.severity === b.dataset.value ? "" : b.dataset.value;
      s.offset = 0;
      await refresh();
      return;
    }
    if (a === "bucket") {
      resetTableScroll = true;
      s.query.start = b.dataset.start;
      s.query.end = new Date(
        new Date(b.dataset.end).getTime() + 60000,
      ).toISOString();
      const local = (t) =>
        new Date(new Date(t).getTime() + 32400000).toISOString().slice(0, 19);
      s.query.startLocal = local(s.query.start);
      s.query.endLocal = local(s.query.end);
      s.offset = 0;
      await refresh();
      return;
    }
    if (a === "page") {
      resetTableScroll = true;
      s.offset = Math.max(0, s.offset + Number(b.dataset.dir) * 60);
      await refresh();
      return;
    }
    if (a === "pattern") {
      s.query = {
        template: s.patterns.find((p) => p.event.id === b.dataset.id).template,
      };
      s.view = "explorer";
      s.offset = 0;
      s.selected = null;
      await refresh();
      return;
    }
    if (a === "label" || a === "pattern-label") {
      await api(ep("label"), {
        event: b.dataset.id,
        label: b.dataset.value || null,
        scope:
          a === "pattern-label" || $("#label-scope")?.checked
            ? "template"
            : "event",
      });
      toast("정답 저장 완료. 재학습 후 모델에 반영됩니다.");
      await refresh();
      return;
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
        if (b.isConnected) b.disabled = false;
      }
    }
  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  try {
    if (form.id === "profile-form") {
      if (s.busy) throw Error("진행 중인 작업이 끝난 뒤 프로필을 만드세요.");
      const p = await api("profiles", { name: new FormData(form).get("name") });
      s.profiles = await api("profiles");
      s.profile = s.profiles.find((v) => v.id === p.id);
      s.patterns = [];
      s.query = {};
      s.offset = 0;
      s.selected = null;
      await refresh();
      toast("분석 프로필을 만들었습니다.");
    }
    if (form.id === "filters") {
      const f = new FormData(form);
      const query = Object.fromEntries([...f].filter(([, value]) => value));
      if (s.query.severity) query.severity = s.query.severity;
      if (s.query.template) query.template = s.query.template;
      for (const k of ["start", "end"])
        if (f.get(k)) {
          query[k + "Local"] = f.get(k);
          query[k] = new Date(f.get(k) + "+09:00").toISOString();
        }
      if (query.start && query.end && query.start >= query.end)
        throw Error("종료 시각은 시작 시각보다 뒤여야 합니다.");
      s.query = query;
      timeFiltersOpen = advancedFiltersOpen = false;
      resetTableScroll = true;
      s.offset = 0;
      s.selected = null;
      await refresh();
    }
    if (form.id === "upload-form") {
      if (s.busy) throw Error("진행 중인 작업이 있습니다.");
      const data = uploadSelection();
      if (pendingFiles.has(s.profile.id))
        throw Error("학습 센터에서 대기 중인 파일을 처리하거나 제거하세요.");
      pendingFiles.set(s.profile.id, data);
      $("#modal").close();
      s.view = "training";
      await refresh();
    }

  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("change", async (event) => {
  try {
    if (event.target.id === "profile") {
      if (s.busy) {
        event.target.value = s.profile.id;
        throw Error("작업 완료 후 프로필을 바꾸세요.");
      }
      s.profile = s.profiles.find((p) => p.id === event.target.value);
      s.query = {};
      s.offset = 0;
      s.selected = null;
      s.flow = null;
      s.patterns = [];
      await refresh();
    }
    if (event.target.id === "flow-identity") {
      s.flow = await api(ep("flows") + "?identity=" + event.target.value);
      render();
    }
    if (event.target.id === "log-file") {
      if (event.target.files.length) $("#log-path").value = "";
      event.target.form.elements.base_date.value = "";
      $("#base-date-field").hidden = true;
      $("#upload-submit").disabled = true;
      $("#preview-result").innerHTML = "";
      ++previewRevision;
      if (event.target.files.length) await preview(true);
    } else if (event.target.form?.id === "upload-form" && ["encoding", "offset", "base_date"].includes(event.target.name) && ($("#log-file").files.length || $("#log-path").value.trim())) {
      await preview(event.target.name === "encoding");
    }
  } catch (e) {
    toast(e.message, true);
  }
});
app.addEventListener("input", (event) => {
  if (event.target.id === "log-path") {
    if (event.target.value.trim()) $("#log-file").value = "";
    event.target.form.elements.base_date.value = "";
    $("#base-date-field").hidden = true;
    ++previewRevision;
    $("#upload-submit").disabled = true;
    $("#preview-result").textContent = "";
    return;
  }
  if (event.target.form?.id !== "upload-form" || !event.target.name.startsWith("map_")) return;
  ++previewRevision;
  $("#upload-submit").disabled = true;
  $("#preview-result").textContent = "필드 매핑을 수정했습니다. 미리보기를 갱신하세요.";
});
app.addEventListener("toggle", (event) => {
  if (event.target.id === "advanced-filters" && event.target.isConnected)
    advancedFiltersOpen = event.target.open;
  if (event.target.id === "time-filters" && event.target.isConnected)
    timeFiltersOpen = event.target.open;
}, true);
app.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.id === "local-query") {
    e.preventDefault();
    void searchLocal();
    return;
  }
  if (e.key === "Enter" && e.target.matches("tr[data-action]"))
    e.target.click();
});
try {
  s.profiles = await api("profiles");
  s.profile = s.profiles[0] || null;
  render();
  await refresh();
} catch (e) {
  app.innerHTML =
    '<div class="boot"><h1>서버에 연결할 수 없습니다</h1>' + esc(e.message) + '<p><a class="secondary" href="/">다시 시도</a></p></div>';
}
