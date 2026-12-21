// =====================================================================
// app.js - 화면 제어
// =====================================================================
import { NS, RDF_TYPE, shorten, lexical, isBlank, Graph, toTurtle } from './rdf.js';
import { loadKnowledge, validate, resultsGraph, exportKG, STATUS } from './validator.js';
import { QueryEngine } from './sparql.js';
import { explain, RULE_NAMES } from './reasoner.js';
import { shaclReportGraph } from './shacl.js';
import { iriOf } from './model.js';
import { renderTopology } from './diagram.js';
import { SECTIONS, renderEditor, applyField, blankRow } from './editor.js';
import { parseQuestion, groundIntent, answerIntent, interpretPrompt, explainPrompt, baselinePrompt, parseJsonLoose, verifyExplanation, compareBaseline, templateAnswer, VERDICT } from './nl.js';
import { pathHops, incidentReport, reviewReportMarkdown, OUTSIDE_CHECKS } from './practice.js';

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const SCENARIOS = ['s1-normal.json', 's2-errors.json', 's3-insufficient.json', 's4-incident.json', 's5-peering.json'];
const N = NS.ncp;
const state = { kb: null, config: null, report: null, scenario: 's1-normal.json', scenarios: {}, questions: [], selected: null, filter: 'issues', search: '', llm: null, llmKind: '', lastDiag: null, testRows: [] };

// ---------------------------------------------------------------- 시작
async function boot(saved) {
  // 호스팅 환경에서 .ttl/.rq 확장자를 제공하지 않으면 같은 내용의 .txt 사본을 읽는다
  const get = async p => {
    let r = await fetch(p).catch(() => null);
    if ((!r || !r.ok) && /\.(ttl|rq)$/.test(p)) r = await fetch(p + '.txt').catch(() => null);
    if (!r || !r.ok) throw new Error(p + ' ' + (r ? r.status : '네트워크 오류'));
    return r.text();
  };
  try {
    const [onto, shapes, rules, qs, ...scs] = await Promise.all([get('ontology/ncp-vpc.ttl'), get('ontology/ncp-shapes.ttl'), get('rules/ncp-rules.rq'), get('tests/questions.json'), ...SCENARIOS.map(s => get('scenarios/' + s))]);
    state.kb = loadKnowledge({ ontologyTtl: onto, shapesTtl: shapes, rulesText: rules });
    state.questions = JSON.parse(qs);
    SCENARIOS.forEach((s, i) => state.scenarios[s] = JSON.parse(scs[i]));
  } catch (e) {
    $('hl-title').textContent = '파일을 불러오지 못했습니다';
    $('hl-desc').textContent = '웹 서버로 열어야 합니다: python server.py 또는 python -m http.server --directory web  (' + e.message + ')';
    return;
  }
  let cfg = null; let sc = state.scenario;
  if (saved && saved.config) { cfg = saved.config; sc = saved.scenario || 'custom'; }
  else { try { const ls = JSON.parse(localStorage.getItem('csv.config') || 'null'); if (ls && ls.config) { cfg = ls.config; sc = ls.scenario || 'custom'; } } catch { } }
  state.scenario = sc;
  state.config = cfg || clone(state.scenarios['s1-normal.json']);
  $('scenario').innerHTML = SCENARIOS.map(s => `<option value="${s}">${esc(state.scenarios[s].meta.name)}</option>`).join('') + '<option value="custom">직접 만든 구성안</option>';
  $('scenario').value = SCENARIOS.includes(sc) ? sc : 'custom';
  bind();
  revalidate(true);
  renderOntology(); renderGuide(); renderScenarioTable(); renderTestTable();
  route();
  detectLLM();
  window.claude?.hot?.snapshot?.(() => ({ config: state.config, scenario: state.scenario }));
}
const clone = o => JSON.parse(JSON.stringify(o));

function revalidate(full) {
  const t = performance.now();
  state.report = validate(state.kb, state.config);
  state.report.uiMs = Math.round(performance.now() - t);
  try { localStorage.setItem('csv.config', JSON.stringify({ config: state.config, scenario: state.scenario })); } catch { }
  renderReview();
  if (full) renderEdit(); else refreshEditStatus();
  renderDiagSelects(); renderFlowsTable(); renderExamples();
  if (location.hash === '#ontology') renderInferStats();
}

// ---------------------------------------------------------------- 라우팅
const VIEWS = ['review', 'edit', 'ask', 'diagnose', 'ontology', 'tests', 'guide'];
function route() {
  const h = (location.hash || '#review').slice(1); const v = VIEWS.includes(h) ? h : 'review';
  for (const x of VIEWS) $('v-' + x).classList.toggle('on', x === v);
  document.querySelectorAll('.tabs a').forEach(a => { if (a.getAttribute('href') === '#' + v) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  if (v === 'ontology') renderInferStats();
}

// ---------------------------------------------------------------- 구성 검토
function renderReview() {
  const r = state.report, c = r.counts;
  const vio = r.results.filter(x => x.status === 'VIOLATION');
  const top = vio.length ? vio[0] : null;
  $('hl-title').textContent = vio.length ? `규칙 위반 ${c.VIOLATION}건, 먼저 고칠 곳은 ${top.focusName}` : c.INSUFFICIENT ? `위반은 없고, 확인이 필요한 정보 ${c.INSUFFICIENT}건` : '이 구성안은 NCP 설계 규칙을 모두 만족합니다';
  $('hl-desc').textContent = (state.config.meta?.name || '') + (state.config.meta?.description ? ' — ' + state.config.meta.description : '');
  const k = [['VIOLATION', '규칙 위반', true], ['INSUFFICIENT', '정보 부족'], ['PASS', '정상'], ['NOT_APPLICABLE', '해당 없음'], ['advisories', '권고']];
  $('kpis').innerHTML = k.map(([key, label, isKey]) => `<button class="kpi s-${key === 'advisories' ? 'INSUFFICIENT' : key}${isKey ? ' key' : ''}" data-filter="${key}"><b>${c[key]}</b><span>${label}</span><div class="bar"></div></button>`).join('');
  $('stats').textContent = `입력 트리플 ${r.stats.asserted} · TBox ${r.stats.tbox} · OWL 2 RL 추론 +${r.stats.inferred} (${r.stats.rounds}회 반복) · SHACL 검사 · SPARQL 질의 ${r.stats.queries}개 실행 · 규칙 ${r.stats.rules}개 · ${r.uiMs}ms`;
  renderTopo();
  renderFilters(); renderResults();
  if (state.selected) renderSide(state.selected);
}
function renderTopo() {
  $('topo').innerHTML = renderTopology(state.config, state.report, { showFlows: $('show-flows').checked });
  if (state.selected) $('topo').querySelectorAll(`[data-iri="${CSS.escape(state.selected)}"]`).forEach(n => n.classList.add('sel'));
}
const CATS = () => [...new Set(state.kb.order.map(id => state.kb.meta.get(id).category))];
function renderFilters() {
  const f = state.filter;
  const btn = (key, label) => `<button class="chip-f" data-filter="${esc(key)}" aria-pressed="${f === key}">${esc(label)}</button>`;
  $('filters').innerHTML = btn('issues', '위반·정보 부족·권고') + btn('all', '전체') + CATS().map(c => btn('cat:' + c, c)).join('') + `<input id="search" type="search" placeholder="자원·규칙 검색" value="${esc(state.search)}" aria-label="결과 검색">`;
}
function filteredResults() {
  const f = state.filter, q = state.search.trim().toLowerCase();
  let rs = state.report.results;
  if (f === 'issues') rs = rs.filter(r => r.status === 'VIOLATION' || r.status === 'INSUFFICIENT' || r.advisories.length);
  else if (['VIOLATION', 'INSUFFICIENT', 'PASS', 'NOT_APPLICABLE'].includes(f)) rs = rs.filter(r => r.status === f);
  else if (f === 'advisories') rs = rs.filter(r => r.advisories.length);
  else if (f.startsWith('cat:')) rs = rs.filter(r => r.category === f.slice(4));
  else if (f.startsWith('focus:')) rs = rs.filter(r => r.focus === f.slice(6));
  if (q) rs = rs.filter(r => (r.focusName + r.ruleLabel + r.messages.join(' ')).toLowerCase().includes(q));
  const ord = { VIOLATION: 0, INSUFFICIENT: 1, PASS: 2, NOT_APPLICABLE: 3 };
  return rs.slice().sort((a, b) => ord[a.status] - ord[b.status] || (b.advisories.length - a.advisories.length));
}
function resultCard(r) {
  return `<article class="rc s-${r.status}"><header><span class="badge">${esc(r.statusKo)}</span><b>${esc(r.ruleLabel)}</b><span class="muted">${esc(r.focusName)}</span></header>
    <ul>${r.messages.map(m => `<li>${esc(m)}</li>`).join('')}</ul>
    ${r.advisories.map(a => `<p class="adv">권고: ${esc(a)}</p>`).join('')}
    ${r.status === 'VIOLATION' ? `<p class="fix"><b>개선:</b> ${esc(r.fix)}</p>` : ''}
    <p class="meta">근거: <a href="${esc(r.docUrl)}" target="_blank" rel="noopener">${esc(r.basis)} · ${esc(r.docNote)}</a> · 검증 방식: ${esc(r.checkedBy)}</p></article>`;
}
function renderResults() {
  const rs = filteredResults();
  $('results').innerHTML = rs.length ? rs.slice(0, 300).map(resultCard).join('') : '<p class="muted">조건에 맞는 결과가 없습니다.</p>';
}
function renderSide(iri) {
  const r = state.report, g = r.inferred;
  const rs = r.results.filter(x => x.focus === iri);
  const types = g.objects(iri, RDF_TYPE).filter(t => !isBlank(t) && t.startsWith(N)).map(t => ({ t, inf: g.isInferred(iri, RDF_TYPE, t) }));
  const props = g.match(iri, null, null).filter(([, p, o]) => p !== RDF_TYPE && !isBlank(o) && (p.startsWith(N) || p === NS.rdfs + 'label'));
  const row = ([s, p, o]) => { const inf = g.isInferred(s, p, o); const j = g.just.get(Graph.key(s, p, o)); return `<div><code>${esc(shorten(p))}</code> → ${esc(o.startsWith('"') ? lexical(o) : g.label(o))} ${inf ? `<span class="badge" style="--sc:var(--acc)" title="${esc(RULE_NAMES[j.rule] || '')}">추론 ${esc(j.rule)}</span>` : ''}</div>`; };
  $('side').innerHTML = `<h3>${esc(g.label(iri))}</h3><p class="k">${types.map(x => esc(shorten(x.t).replace('ncp:', '')) + (x.inf ? '<sup title="OWL 추론">추론</sup>' : '')).join(' · ')}</p>
    <h4 style="margin:14px 0 6px">판정 ${rs.length}건</h4>${rs.map(resultCard).join('') || '<p class="muted">이 자원을 대상으로 한 판정이 없습니다.</p>'}
    <h4 style="margin:14px 0 6px">지식 그래프의 사실 (입력 + 추론)</h4><div class="dl">${props.slice(0, 40).map(row).join('')}</div>
    ${explainBlock(iri)}`;
}
function explainBlock(iri) {
  const g = state.report.inferred;
  const pick = [N + 'inVpc', N + 'inZone', N + 'hasPublicIp', N + 'routeTable', N + 'srcVpc', N + 'dstVpc'].map(p => [p, g.objects(iri, p).find(o => g.isInferred(iri, p, o))]).find(([, o]) => o)
    || [RDF_TYPE, g.objects(iri, RDF_TYPE).find(t => g.isInferred(iri, RDF_TYPE, t) && !isBlank(t) && /Public|Private|Nat|General|Dedicated|WithPublic|LoadBalancer/.test(t))];
  if (!pick || !pick[1]) return '';
  const tree = explain(g, iri, pick[0], pick[1], 0, 4);
  const lab = t => `${esc(g.label(t[0]))} <code>${esc(shorten(t[1]))}</code> ${esc(t[2].startsWith('"') ? lexical(t[2]) : (isBlank(t[2]) ? '(제약)' : g.label(t[2])))}`;
  const rec = n => `<li>${lab(n.triple)} ${n.asserted ? '<span class="muted">(입력/TBox)</span>' : `<b>← ${esc(n.rule)}</b> <span class="muted">${esc(RULE_NAMES[n.rule] || '')}</span>`}${n.children.length ? `<ul>${n.children.filter(c => !isBlank(c.triple[0]) || !c.asserted).map(rec).join('')}</ul>` : ''}</li>`;
  return `<h4 style="margin:14px 0 6px">추론 근거 설명 (XAI)</h4><div class="tree"><ul>${rec(tree)}</ul></div>`;
}

// ---------------------------------------------------------------- 구성 편집
function statusOfId(id) { return state.report.perResource.get(iriOf(id)) || 'NONE'; }
function renderEdit() {
  const m = state.config.meta = state.config.meta || {};
  $('meta-name').value = m.name || ''; $('meta-region').value = m.region || ''; $('meta-desc').value = m.description || '';
  $('ed-nav').innerHTML = SECTIONS.map(s => `<a href="#edit" data-jump="ed-${s.kind}">${esc(s.title)} ${(state.config[s.kind] || []).length}</a>`).join('');
  $('editor').innerHTML = renderEditor(state.config, statusOfId);
  $('json-ed').value = JSON.stringify(state.config, null, 2);
}
function refreshEditStatus() {
  document.querySelectorAll('.ed-card').forEach(card => {
    const idEl = card.querySelector('[data-f$=".id"]'); if (!idEl) return;
    const st = statusOfId(idEl.value);
    card.className = 'ed-card s-' + st;
    const dot = card.querySelector('.st-dot'); if (dot) dot.className = 'st-dot s-' + st;
    const lab = card.querySelector('.ed-foot .muted'); if (lab) lab.textContent = { VIOLATION: '규칙 위반 있음', INSUFFICIENT: '정보 부족', PASS: '정상', NOT_APPLICABLE: '해당 없음', NONE: '' }[st] || '';
  });
  $('json-ed').value = JSON.stringify(state.config, null, 2);
}
let timer = null;
function scheduleValidate() { clearTimeout(timer); timer = setTimeout(() => { state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(false); }, 350); }

// ---------------------------------------------------------------- AI 질의응답
async function detectLLM() {
  const label = $('llm-state');
  try {
    const r = await fetch('api/llm/health', { method: 'GET' });
    if (r.ok) { const j = await r.json(); if (j.configured) { state.llm = async p => { const x = await fetch('api/llm', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt: p }) }); const k = await x.json(); if (!x.ok) throw new Error(k.error || x.status); return k.text; }; state.llmKind = `로컬 서버 · ${j.model || ''}`; } else state.llmKind = '서버에 LLM 키가 설정되지 않음'; }
  } catch { }
  if (!state.llm && window.claude?.use) {
    label.textContent = '(Claude 연결 확인 중…)';
    const sample = await window.claude.use('sample').catch(() => null);
    if (sample) { state.llm = async p => (await sample(p, { modelTier: 'default', cache: false })).text; state.llmKind = 'Claude'; }
  }
  label.textContent = state.llm ? `(${state.llmKind} 연결됨)` : `(LLM 없음: 규칙 기반 해석기로 동작${state.llmKind ? ' · ' + state.llmKind : ''})`;
  $('use-llm').checked = !!state.llm; $('use-llm').disabled = !state.llm; $('cmp-llm').disabled = !state.llm;
  $('t-llm').disabled = !state.llm;
}
function renderExamples() {
  const sc = state.scenario;
  const qs = state.questions.filter(q => q.scenario === sc);
  const list = qs.length ? qs.map(q => q.question) : genericExamples();
  $('examples').innerHTML = list.map(q => `<button type="button" data-ex="${esc(q)}">${esc(q)}</button>`).join('');
}
function genericExamples() {
  const c = state.config; const sv = c.servers?.[0]?.id, db = c.cloudDbs?.[0]?.id, nat = c.natGateways?.[0]?.id, sn = c.subnets?.[0]?.name;
  return [sv && `${sv} 서버는 인터넷으로 나갈 수 있나요?`, sv && db && `${sv}에서 ${db}로 3306 접속이 안 돼요`, nat && `${nat} NAT Gateway 구성 확인해줘`, 'Subnet 대역 겹치는 거 있어?', sv && `${sv}에 공인 IP 붙이면 되죠?`, 'web-99 서버 상태 알려줘', 'AWS Security Group 설정법 알려줘'].filter(Boolean);
}
async function ask(q) {
  const out = $('ask-out'); const cfg = state.config, kb = state.kb;
  const useLLM = $('use-llm').checked && state.llm, cmp = $('cmp-llm').checked && state.llm;
  out.innerHTML = `<div class="step"><h4><span class="n">1</span>질문 해석 ${useLLM ? '(LLM)' : '(규칙 기반)'}</h4><p class="muted">처리 중…</p></div>`;
  let raw, interpErr = '';
  if (useLLM) { try { raw = parseJsonLoose(await state.llm(interpretPrompt(q, cfg, kb))); raw.question = q; raw.source = 'llm'; } catch (e) { interpErr = String(e.message || e); raw = parseQuestion(q, cfg); } }
  else raw = parseQuestion(q, cfg);
  const intent = groundIntent(raw, cfg, kb); intent.question = q;
  const ans = answerIntent(intent, cfg, kb, state.report);
  const step1 = `<div class="step"><h4><span class="n">1</span>질문 해석 — ${raw.source === 'llm' ? 'LLM (System 1)' : '규칙 기반 해석기'}</h4>
    ${interpErr ? `<p class="badv">LLM 해석 실패(${esc(interpErr)}) → 규칙 기반 해석기로 대체</p>` : ''}
    <pre class="json">${esc(JSON.stringify({ intent: raw.intent, resources: raw.resources, unknown: raw.unknown, topics: raw.topics, change: raw.change, flow: raw.flow, scope: raw.scope }, null, 1))}</pre>
    <p><b>온톨로지 기반 교정:</b> ${intent.fixes?.length ? intent.fixes.map(esc).join(' · ') : '고칠 것 없음'} → 의도 <code>${esc(intent.intent)}</code></p></div>`;
  const vcls = ['PASS', 'VIOLATION', 'INSUFFICIENT', 'NOT_APPLICABLE'].includes(ans.verdict) ? ans.verdict : 'NONE';
  let extra = '';
  if (ans.flowIri && ans.after) { const hops = pathHops(ans.after, ans.flowIri, cfg); state.lastDiag = { ans, hops }; extra = hopsHtml(hops); }
  if (ans.changeText) extra += `<p class="muted">가정한 변경: ${esc(ans.changeText)} (원래 구성안은 바뀌지 않음)</p>`;
  const step2 = `<div class="step"><h4><span class="n">2</span>온톨로지 판정 (System 2: OWL 추론 + SHACL + SPARQL)</h4>
    <div class="verdict s-${vcls}"><span class="big">${esc(VERDICT[ans.verdict])}</span><span>${esc(ans.headline)}</span></div>${extra}
    <ul class="facts">${ans.facts.slice(0, 10).map(f => `<li><span class="badge s-${f.status}" style="--sc:var(--${f.status === 'VIOLATION' ? 'bad' : f.status === 'INSUFFICIENT' ? 'warn' : 'ok'})">${esc(f.statusKo)}</span> <b>${esc(f.resource)}</b> · ${esc(f.rule)}: ${esc(f.message)} <a href="${esc(f.docUrl)}" target="_blank" rel="noopener">근거</a></li>`).join('')}</ul>
    ${ans.lines.map(l => `<p class="muted">${esc(l)}</p>`).join('')}</div>`;
  out.innerHTML = step1 + step2 + `<div class="step" id="st3"><h4><span class="n">3</span>답변</h4><div class="ans">${esc(templateAnswer(ans))}</div><p class="muted">${useLLM ? 'LLM이 설명 문장을 만드는 중…' : '규칙 기반 템플릿 답변 (LLM을 켜면 문장으로 다듬고, 다듬은 결과를 다시 검증합니다)'}</p></div>` + (cmp ? '<div class="step" id="st4"><h4><span class="n">4</span>일반 LLM과 비교</h4><p class="muted">검증 도구 없이 같은 질문을 LLM에 묻는 중…</p></div>' : '');
  if (useLLM) {
    try {
      const j = parseJsonLoose(await state.llm(explainPrompt(q, ans)));
      const v = verifyExplanation(j, ans, cfg);
      $('st3').innerHTML = `<h4><span class="n">3</span>답변 — LLM 설명 + 출력 검증</h4>` + (v.ok
        ? `<div class="ans">${esc(j.answer)}</div><p class="okv">✓ 검증 통과: 판정·근거·자원 이름이 온톨로지 결과와 일치하고 추측 표현이 없습니다.</p>`
        : `<p class="badv">✗ LLM 설명 거부: ${esc(v.problems.join(' / '))}</p><details><summary>거부된 LLM 문장 보기</summary><div class="ans">${esc(j.answer)}</div></details><div class="ans">${esc(templateAnswer(ans))}</div><p class="muted">거부했으므로 온톨로지 결과로 만든 템플릿 답변을 보여 줍니다.</p>`);
    } catch (e) { $('st3').querySelector('p.muted').textContent = 'LLM 설명 실패: ' + (e.message || e) + ' → 템플릿 답변 사용'; }
  }
  if (cmp) {
    try {
      const b = parseJsonLoose(await state.llm(baselinePrompt(q, cfg)));
      const c = compareBaseline(b, ans);
      $('st4').innerHTML = `<h4><span class="n">4</span>일반 LLM과 비교 (구성안 JSON만 주고 질문)</h4><p>일반 LLM 판정: <b>${esc(VERDICT[c.verdict] || c.verdict)}</b> · 온톨로지 판정: <b>${esc(VERDICT[ans.verdict])}</b> → ${c.agree ? '<span class="okv">일치</span>' : '<span class="badv">불일치</span>'}</p><div class="ans">${esc(b.answer || '')}</div>`;
    } catch (e) { $('st4').querySelector('p').textContent = '비교 실패: ' + (e.message || e); }
  }
}
function hopsHtml(hops) {
  const tag = { PASS: '통과', VIOLATION: '차단', INSUFFICIENT: '정보 부족', NOT_APPLICABLE: '—' };
  return `<div class="hops">${hops.map(h => `<div class="hop s-${h.status}"><span class="tag">${tag[h.status]}</span><b>${esc(h.name)}</b><span>${esc(h.detail)}</span>${h.msgs.map(m => `<em>${esc(m)}</em>`).join('')}</div>`).join('')}</div>`;
}

// ---------------------------------------------------------------- 통신 진단
function endpointOptions() {
  const c = state.config; const o = [];
  for (const [k, lab] of [['servers', '서버'], ['cloudDbs', 'DB'], ['loadBalancers', 'LB']]) for (const r of c[k] || []) o.push([r.id, `${lab} · ${r.name || r.id}`]);
  o.push(['internet', '인터넷'], ['cidr', '외부 CIDR (아래 입력)']);
  return o;
}
function renderDiagSelects() {
  const o = endpointOptions();
  for (const id of ['dg-from', 'dg-to']) { const el = $(id); const v = el.value; el.innerHTML = o.map(([val, lab]) => `<option value="${esc(val)}">${esc(lab)}</option>`).join(''); if (o.some(x => x[0] === v)) el.value = v; }
  if (!$('dg-to').dataset.init && o.length > 1) { $('dg-to').value = o[Math.min(1, o.length - 1)][0]; $('dg-to').dataset.init = '1'; }
}
function runDiag(e) {
  e?.preventDefault();
  const cidr = $('dg-cidr').value.trim();
  const ep = v => v === 'cidr' ? cidr : v;
  const proto = $('dg-proto').value, port = Number($('dg-port').value) || null;
  const intent = { intent: 'flow', resources: [], unknown: [], rules: [], flow: { from: ep($('dg-from').value), to: ep($('dg-to').value), protocol: proto, port: proto === 'ICMP' ? null : port } };
  if (proto !== 'ICMP' && !port) { $('diag-out').innerHTML = '<p class="badv">TCP/UDP는 포트를 입력해야 합니다.</p>'; return; }
  const ans = answerIntent(intent, state.config, state.kb, state.report);
  const hops = pathHops(ans.after, ans.flowIri, state.config);
  state.lastDiag = { ans, hops };
  const vcls = ['PASS', 'VIOLATION', 'INSUFFICIENT'].includes(ans.verdict) ? ans.verdict : 'NONE';
  $('diag-out').innerHTML = `<div class="step"><div class="verdict s-${vcls}"><span class="big">${esc(VERDICT[ans.verdict])}</span><span>${esc(ans.headline)}</span></div>${hopsHtml(hops)}
    <ul class="facts">${ans.facts.filter(f => f.status !== 'PASS').map(f => `<li><b>${esc(f.rule)}</b>: ${esc(f.message)} → ${esc(f.fix)} <a href="${esc(f.docUrl)}" target="_blank" rel="noopener">근거</a></li>`).join('')}</ul>
    ${ans.lines.map(l => `<p class="muted">${esc(l)}</p>`).join('')}
    <details><summary>구성안 밖 점검 항목 (이 도구가 검증하지 않음)</summary><ul>${OUTSIDE_CHECKS.map(x => `<li>${esc(x)}</li>`).join('')}</ul></details></div>`;
}
function renderFlowsTable() {
  const r = state.report; const flowRules = ['R34', 'R35', 'R36'];
  const flows = new Map();
  for (const x of r.results) if (x.focusKind === 'flows' && flowRules.includes(x.ruleId)) { if (!flows.has(x.focus)) flows.set(x.focus, { name: x.focusName, rs: {} }); flows.get(x.focus).rs[x.ruleId] = x; }
  const cell = x => x ? `<span class="badge s-${x.status}">${esc(x.statusKo)}</span>${x.status !== 'PASS' && x.status !== 'NOT_APPLICABLE' ? `<br><span class="muted">${esc(x.messages[0])}</span>` : ''}` : '<span class="muted">—</span>';
  $('flows-table').innerHTML = `<thead><tr><th>통신</th><th>R34 경로</th><th>R35 ACG</th><th>R36 Network ACL</th></tr></thead><tbody>${[...flows.values()].map(f => `<tr><td>${esc(f.name)}</td><td>${cell(f.rs.R34)}</td><td>${cell(f.rs.R35)}</td><td>${cell(f.rs.R36)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">등록된 통신 요구사항이 없습니다. 구성 편집에서 추가하거나 위에서 진단하세요.</td></tr>'}</tbody>`;
}
function makeIncident() {
  const d = state.lastDiag;
  const findings = [];
  if (d) findings.push({ title: d.ans.flowLabel, hops: d.hops, results: d.ans.facts.map(f => ({ status: f.status, ruleLabel: f.rule, focusName: f.resource, messages: [f.message], fix: f.fix, docUrl: f.docUrl })) });
  const others = state.report.results.filter(r => r.status === 'VIOLATION' && ['R16', 'R18', 'R24', 'R32', 'R34', 'R35', 'R36', 'R14', 'R15'].includes(r.ruleId));
  if (others.length) findings.push({ title: '구성안 전체에서 찾은 통신 관련 위반', results: others });
  const o = { customer: $('ir-customer').value, occurredAt: $('ir-at').value, symptom: $('ir-symptom').value || (d ? d.ans.flowLabel + ' 통신 불가' : ''), sender: $('ir-sender').value, org: '', timeline: $('ir-timeline').value };
  $('ir-out').textContent = incidentReport(o, findings, state.config);
}


// ---------------------------------------------------------------- 온톨로지
function dl(g, c) {
  const eq = g.objects(c, NS.owl + 'equivalentClass')[0]; if (!eq || !isBlank(eq)) return '';
  const nm = x => shorten(x).replace(/^ncp:/, '');
  const ex = x => {
    if (!isBlank(x)) return nm(x);
    const inter = g.value(x, NS.owl + 'intersectionOf'); if (inter) return g.list(inter).map(ex).join(' ⊓ ');
    const uni = g.value(x, NS.owl + 'unionOf'); if (uni) return '(' + g.list(uni).map(ex).join(' ⊔ ') + ')';
    const one = g.value(x, NS.owl + 'oneOf'); if (one) return '{' + g.list(one).map(nm).join(', ') + '}';
    const p = g.value(x, NS.owl + 'onProperty');
    const hv = g.value(x, NS.owl + 'hasValue'); if (hv) return `∃${nm(p)}.{${nm(hv)}}`;
    const sv = g.value(x, NS.owl + 'someValuesFrom'); if (sv) return `∃${nm(p)}.${nm(sv)}`;
    return '?';
  };
  return `${nm(c)} ≡ ${ex(eq)}`;
}
function renderOntology() {
  const g = state.kb.tbox; const SCO = NS.rdfs + 'subClassOf';
  const classes = g.subjects(RDF_TYPE, NS.owl + 'Class').filter(c => !isBlank(c) && c.startsWith(N));
  const parents = c => g.objects(c, SCO).filter(p => !isBlank(p) && p.startsWith(N));
  const roots = classes.filter(c => !parents(c).length && !g.objects(c, NS.owl + 'equivalentClass').some(isBlank) && !['ValidationRule', 'ValidationResult', 'Status', 'Exposure', 'SubnetUsage', 'TargetType', 'Zone', 'Direction', 'RuleAction'].includes(c.replace(N, '')));
  const kids = c => classes.filter(x => parents(x).includes(c));
  const defined = classes.filter(c => dl(g, c));
  const rec = (c, d = 0) => `<li>${esc(g.label(c))}${kids(c).length && d < 5 ? `<ul>${kids(c).map(k => rec(k, d + 1)).join('')}</ul>` : ''}</li>`;
  $('tree').innerHTML = `<ul>${roots.map(r => rec(r)).join('')}</ul><h3 style="font-size:16px;margin:14px 0 6px">정의 클래스 ${defined.length}개 (추론으로 자동 분류)</h3><ul>${defined.map(c => `<li><span class="d">${esc(dl(g, c))}</span></li>`).join('')}</ul>`;
  const chains = g.match(null, NS.owl + 'propertyChainAxiom', null).map(([p, , l]) => `<div><code>${esc(g.list(l).map(x => shorten(x).replace('ncp:', '')).join(' ∘ '))} ⊑ ${esc(shorten(p).replace('ncp:', ''))}</code> <span class="muted">${esc(g.label(p))}</span></div>`);
  const invs = g.match(null, NS.owl + 'inverseOf', null).map(([a, , b]) => `<div><code>${esc(shorten(a).replace('ncp:', ''))} ≡ ${esc(shorten(b).replace('ncp:', ''))}⁻</code></div>`);
  const disj = g.match(null, NS.owl + 'disjointWith', null).map(([a, , b]) => `<div><code>${esc(shorten(a).replace('ncp:', ''))} ⊓ ${esc(shorten(b).replace('ncp:', ''))} ⊑ ⊥</code></div>`);
  $('props').innerHTML = chains.join('') + invs.join('') + disj.join('');
  // 다운로드
  const files = [['ncp-vpc.ttl', () => state.kb.ontologyTtl, 'text/turtle', '온톨로지 (OWL)'], ['ncp-shapes.ttl', () => state.kb.shapesTtl, 'text/turtle', 'SHACL 제약'], ['ncp-rules.rq', () => state.kb.rulesText, 'application/sparql-query', 'SPARQL 규칙'],
    ['kg-asserted.ttl', () => exportKG(state.report, 'asserted'), 'text/turtle', '지식 그래프 (입력)'], ['kg-inferred.ttl', () => exportKG(state.report, 'inferred'), 'text/turtle', '지식 그래프 (추론 포함)'],
    ['validation-results.ttl', () => toTurtle(resultsGraph(state.report)), 'text/turtle', '검증 결과 RDF'], ['shacl-report.ttl', () => toTurtle(shaclReportGraph(state.report.shacl)), 'text/turtle', 'SHACL 보고서']];
  $('downloads').innerHTML = files.map(([f, , , lab], i) => `<button class="btn sm" data-dl="${i}">${esc(lab)}</button>`).join('');
  $('downloads').onclick = e => { const b = e.target.closest('[data-dl]'); if (!b) return; const [f, fn, mime] = files[Number(b.dataset.dl)]; saveFile(f, fn(), mime); };
  // SPARQL 예시
  const samples = [
    ['인터넷 아웃바운드가 필요한 Private Subnet 서버와 경로', `PREFIX ncp: <${N}>\nPREFIX rdfs: <${NS.rdfs}>\nSELECT ?server ?subnet ?rt ?dest ?target WHERE {\n  ?s a ncp:Server ; rdfs:label ?server ; ncp:requiresInternetOutbound true ; ncp:inSubnet ?sn .\n  ?sn a ncp:PrivateSubnet ; rdfs:label ?subnet ; ncp:routeTable ?r .\n  ?r rdfs:label ?rt ; ncp:hasRoute ?route .\n  ?route ncp:destination ?dest .\n  OPTIONAL { ?route ncp:target ?t . ?t rdfs:label ?target }\n} ORDER BY ?server`],
    ['서버가 속한 VPC (속성 체인 inSubnet∘inVpc 추론 결과)', `PREFIX ncp: <${N}>\nPREFIX rdfs: <${NS.rdfs}>\nSELECT ?server ?vpc WHERE { ?s a ncp:Server ; rdfs:label ?server ; ncp:inVpc ?v . ?v rdfs:label ?vpc . }`],
    ['같은 질문을 속성 경로로 (추론 없이도 동작)', `PREFIX ncp: <${N}>\nPREFIX rdfs: <${NS.rdfs}>\nSELECT ?server ?vpc WHERE { ?s a ncp:Server ; rdfs:label ?server ; ncp:inSubnet/ncp:inVpc ?v . ?v rdfs:label ?vpc . }`],
    ['자원 종류별 개수 (추론된 클래스 포함)', `PREFIX ncp: <${N}>\nSELECT ?class (COUNT(DISTINCT ?x) AS ?n) WHERE { ?x a ?class . ?x ncp:resourceId ?id . FILTER(STRSTARTS(STR(?class), STR(ncp:))) } GROUP BY ?class ORDER BY DESC(?n)`],
    ['검증 결과도 RDF: 규칙 위반 목록', `PREFIX ncp: <${N}>\nPREFIX rdfs: <${NS.rdfs}>\nSELECT ?rule ?focus ?msg WHERE { ?r a ncp:ValidationResult ; ncp:status ncp:VIOLATION ; ncp:resultOf ?ru ; ncp:focusNode ?f ; ncp:message ?msg . ?ru rdfs:label ?rule . ?f rdfs:label ?focus . }`],
    ['Subnet CIDR 겹침 직접 찾기 (정수 범위 비교)', `PREFIX ncp: <${N}>\nPREFIX rdfs: <${NS.rdfs}>\nSELECT ?a ?ac ?b ?bc WHERE {\n  ?x a ncp:Subnet ; rdfs:label ?a ; ncp:cidr ?ac ; ncp:netStart ?s1 ; ncp:netEnd ?e1 ; ncp:inVpc ?v .\n  ?y a ncp:Subnet ; rdfs:label ?b ; ncp:cidr ?bc ; ncp:netStart ?s2 ; ncp:netEnd ?e2 ; ncp:inVpc ?v .\n  FILTER (STR(?a) < STR(?b) && ?s1 <= ?e2 && ?s2 <= ?e1)\n}`],
    ...state.kb.rules.blocks.filter(b => b.kind === 'violation').slice(0, 80).map(b => [`[${b.rule}] ${b.msg.slice(0, 50)}`, b.query]),
  ];
  $('q-sample').innerHTML = samples.map(([l], i) => `<option value="${i}">${esc(l)}</option>`).join('');
  $('q-sample').onchange = () => { $('q-text').value = samples[Number($('q-sample').value)][1]; };
  $('q-text').value = samples[0][1];
}
function renderInferStats() {
  const r = state.report; const byRule = {};
  for (const [, j] of r.inferred.just) byRule[j.rule] = (byRule[j.rule] || 0) + 1;
  $('infer-stats').innerHTML = `<div>입력(ABox) ${r.stats.asserted} · TBox ${r.stats.tbox} · 추론 +${r.stats.inferred} · 반복 ${r.stats.rounds}회 · 일관성 위반 ${r.inconsistencies.length}건</div>` + Object.entries(byRule).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<div><code>${esc(k)}</code> ${esc(RULE_NAMES[k] || '')}: ${v}</div>`).join('');
}
function runSparql() {
  const g = $('q-graph').value === 'asserted' ? new Graph().addAll(state.kb.tbox).addAll(state.report.lifted.graph) : new Graph().addAll(state.report.inferred).addAll(resultsGraph(state.report));
  const t = performance.now();
  try {
    const res = new QueryEngine(g).run($('q-text').value);
    const ms = Math.round(performance.now() - t);
    if (res.type === 'ASK') { $('q-out').innerHTML = `<p><b>${res.boolean}</b></p>`; return; }
    $('q-msg').textContent = `${res.rows.length}행 · ${ms}ms · 그래프 ${g.size} 트리플`;
    const show = v => v === undefined ? '' : v.startsWith('"') ? lexical(v) : g.label(v);
    $('q-out').innerHTML = `<table class="qtable"><thead><tr>${res.vars.map(v => `<th>?${esc(v)}</th>`).join('')}</tr></thead><tbody>${res.rows.slice(0, 300).map(r => `<tr>${res.vars.map(v => `<td>${esc(show(r[v]))}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  } catch (e) { $('q-msg').textContent = '질의 오류: ' + (e.message || e); $('q-out').innerHTML = ''; }
}

// ---------------------------------------------------------------- 시나리오 테스트
function renderScenarioTable() {
  const rows = SCENARIOS.map(s => { const r = validate(state.kb, state.scenarios[s]); return { s, name: state.scenarios[s].meta.name, c: r.counts, vio: [...new Set(r.results.filter(x => x.status === 'VIOLATION').map(x => x.ruleId))], ins: [...new Set(r.results.filter(x => x.status === 'INSUFFICIENT').map(x => x.ruleId))], ms: r.stats.ms.total }; });
  $('scen-table').innerHTML = `<thead><tr><th>시나리오</th><th>정상</th><th>규칙 위반</th><th>정보 부족</th><th>해당 없음</th><th>위반 규칙</th><th>정보 부족 규칙</th><th>시간</th></tr></thead><tbody>${rows.map(r => `<tr><td>${esc(r.name)}</td><td>${r.c.PASS}</td><td>${r.c.VIOLATION}</td><td>${r.c.INSUFFICIENT}</td><td>${r.c.NOT_APPLICABLE}</td><td>${esc(r.vio.join(' '))}</td><td>${esc(r.ins.join(' '))}</td><td>${r.ms}ms</td></tr>`).join('')}</tbody>`;
}
function renderTestTable() {
  const rows = state.testRows;
  $('t-table').innerHTML = `<thead><tr><th>ID</th><th>유형</th><th>질문</th><th>기대</th><th>규칙 기반</th><th>LLM 해석</th><th>LLM 설명 검증</th><th>일반 LLM</th></tr></thead><tbody>${state.questions.map((q, i) => {
    const r = rows[i] || {};
    const cell = (got, ok) => got ? `${esc(VERDICT[got] || got)} ${ok ? '<span class="okv">✓</span>' : '<span class="badv">✗</span>'}` : '<span class="muted">—</span>';
    return `<tr><td>${q.id}</td><td>${esc(q.category)}</td><td>${esc(q.question)}<br><span class="muted">${esc(state.scenarios[q.scenario]?.meta.name || '')}</span></td><td>${esc(VERDICT[q.expect])}${q.expectRule ? ' (' + q.expectRule + ')' : ''}</td><td>${cell(r.rule, r.ruleOk)}</td><td>${cell(r.llm, r.llmOk)}${r.llmErr ? `<br><span class="badv">${esc(r.llmErr)}</span>` : ''}</td><td>${r.explainChecked === undefined ? '<span class="muted">—</span>' : r.explainOk ? '<span class="okv">통과</span>' : `<span class="badv">거부</span><br><span class="muted">${esc((r.explainProblems || []).join(' / '))}</span>`}</td><td>${cell(r.base, r.baseOk)}</td></tr>`;
  }).join('')}</tbody>`;
  const done = rows.filter(Boolean);
  const cnt = (k, ok) => { const xs = done.filter(r => r[k] !== undefined); return xs.length ? `${xs.filter(r => r[ok]).length}/${xs.length}` : '—'; };
  $('t-sum').innerHTML = `<div><b>${cnt('rule', 'ruleOk')}</b>규칙 기반 해석 → 기대 판정 일치</div><div><b>${cnt('llm', 'llmOk')}</b>LLM 해석 → 온톨로지 판정이 기대와 일치</div><div><b>${cnt('explainChecked', 'explainOk')}</b>LLM 설명이 출력 검증을 통과</div><div><b>${cnt('base', 'baseOk')}</b>일반 LLM(검증 없음) 판정이 기대와 일치</div>`;
}
const RULE_MATCH = (ans, q) => ans.verdict === q.expect && (!q.expectRule || ans.facts.some(f => f.ruleId === q.expectRule));
function runRuleTests() {
  const cache = {};
  state.questions.forEach((q, i) => {
    const cfg = state.scenarios[q.scenario]; cache[q.scenario] = cache[q.scenario] || validate(state.kb, cfg);
    const ans = answerIntent(groundIntent(parseQuestion(q.question, cfg), cfg, state.kb), cfg, state.kb, cache[q.scenario]);
    state.testRows[i] = Object.assign(state.testRows[i] || {}, { rule: ans.verdict, ruleOk: RULE_MATCH(ans, q) });
  });
  renderTestTable(); $('t-msg').textContent = '규칙 기반 실행 완료 (이 브라우저에서 방금 실행한 결과)';
}
async function runLlmTests() {
  if (!state.llm) return;
  $('t-llm').disabled = true; const cache = {}; let i = 0;
  for (const q of state.questions) {
    const cfg = state.scenarios[q.scenario]; cache[q.scenario] = cache[q.scenario] || validate(state.kb, cfg);
    const row = state.testRows[i] = state.testRows[i] || {};
    $('t-msg').textContent = `${q.id} 실행 중… (${i + 1}/${state.questions.length})`;
    try {
      const raw = parseJsonLoose(await state.llm(interpretPrompt(q.question, cfg, state.kb))); raw.question = q.question; raw.source = 'llm';
      const ans = answerIntent(groundIntent(raw, cfg, state.kb), cfg, state.kb, cache[q.scenario]);
      row.llm = ans.verdict; row.llmOk = RULE_MATCH(ans, q);
      const j = parseJsonLoose(await state.llm(explainPrompt(q.question, ans)));
      const v = verifyExplanation(j, ans, cfg); row.explainChecked = true; row.explainOk = v.ok; row.explainProblems = v.problems;
      const b = parseJsonLoose(await state.llm(baselinePrompt(q.question, cfg)));
      row.base = String(b.verdict || '').toUpperCase(); row.baseOk = row.base === q.expect; row.baseAnswer = b.answer;
    } catch (e) { row.llmErr = String(e.message || e); if (e.code === 'rate_limited') { $('t-msg').textContent = '요청 한도에 걸려 중단했습니다. 잠시 뒤 다시 실행하세요.'; break; } }
    i++; $('t-prog').style.width = `${Math.round(i / state.questions.length * 100)}%`; renderTestTable();
  }
  $('t-llm').disabled = false; if (i === state.questions.length) $('t-msg').textContent = `LLM 실행 완료 (${state.llmKind}, ${new Date().toLocaleString('ko-KR')})`;
}
function exportTests() {
  const L = ['# 시나리오 테스트 결과 (웹 서비스에서 실행)', '', `실행: ${new Date().toLocaleString('ko-KR')} · LLM: ${state.llmKind || '없음'}`, '', '| ID | 유형 | 질문 | 기대 | 규칙 기반 | LLM 해석 | LLM 설명 검증 | 일반 LLM |', '|---|---|---|---|---|---|---|---|'];
  state.questions.forEach((q, i) => { const r = state.testRows[i] || {}; const c = (v, ok) => v ? `${v} ${ok ? '✓' : '✗'}` : '-'; L.push(`| ${q.id} | ${q.category} | ${q.question} | ${q.expect} | ${c(r.rule, r.ruleOk)} | ${c(r.llm, r.llmOk)} | ${r.explainChecked ? (r.explainOk ? '통과' : '거부: ' + (r.explainProblems || []).join('; ')) : '-'} | ${c(r.base, r.baseOk)} |`); });
  saveFile('scenario-test-results.md', L.join('\n'), 'text/markdown');
}

// ---------------------------------------------------------------- 안내
const ARCH_SVG = `<svg viewBox="0 0 1180 360" width="1180" height="360" role="img" aria-label="시스템 아키텍처">
<defs><marker id="a2" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="currentColor"/></marker></defs>
<g font-size="13" fill="none" stroke="currentColor" style="color:var(--mut)">
<rect x="10" y="40" width="170" height="120" rx="12" fill="var(--bg)"/><rect x="10" y="200" width="170" height="110" rx="12" fill="var(--bg)"/>
<rect x="230" y="40" width="200" height="270" rx="12" fill="var(--panel)" stroke-dasharray="6 4"/>
<rect x="480" y="40" width="250" height="270" rx="12" fill="var(--bg)" stroke="var(--acc)" stroke-width="2"/>
<rect x="780" y="40" width="190" height="120" rx="12" fill="var(--bg)"/><rect x="780" y="200" width="190" height="110" rx="12" fill="var(--panel)" stroke-dasharray="6 4"/>
<rect x="1010" y="110" width="160" height="140" rx="12" fill="var(--bg)"/>
<path d="M180 100 H480" marker-end="url(#a2)"/><path d="M180 255 H230" marker-end="url(#a2)"/><path d="M430 200 H480" marker-end="url(#a2)"/><path d="M730 100 H780" marker-end="url(#a2)"/><path d="M730 255 H780" marker-end="url(#a2)"/><path d="M880 160 V200" marker-end="url(#a2)"/><path d="M970 100 Q1000 100 1010 150" marker-end="url(#a2)"/><path d="M970 255 Q1000 255 1010 220" marker-end="url(#a2)"/>
</g>
<g font-size="14" font-weight="700"><text x="24" y="66">구성안 입력</text><text x="24" y="226">자연어 질문</text><text x="244" y="66">System 1 · LLM</text><text x="494" y="66">System 2 · 온톨로지 계층</text><text x="794" y="66">판정 4가지</text><text x="794" y="226">LLM 설명 + 출력 검증</text><text x="1024" y="136">사용자 결과</text></g>
<g font-size="12.5" style="fill:var(--mut)">
<text x="24" y="90">편집기 · JSON · 예시 5종</text><text x="24" y="110">VPC·Subnet·NAT·Route</text><text x="24" y="128">Server·LB·DB·ACG·NACL</text><text x="24" y="146">Peering·통신 요구사항</text>
<text x="24" y="250">"web-01에서 DB 3306</text><text x="24" y="268">접속이 안 돼요"</text><text x="24" y="290">LLM 키 없으면 규칙 해석기</text>
<text x="244" y="92">질문 → 의도 JSON</text><text x="244" y="112">status / whatif / flow</text><text x="244" y="132">explain / not_found</text><text x="244" y="152">clarify / out_of_scope</text><text x="244" y="186">온톨로지 기반 교정:</text><text x="244" y="204">없는 자원·필드·값 제거</text><text x="244" y="230">판정은 하지 않음</text>
<text x="494" y="92">① Lifting: JSON → RDF ABox</text><text x="494" y="112">   CIDR·포트를 정수 범위로</text><text x="494" y="136">② SHACL 구조 검증 (닫힌 세계)</text><text x="494" y="160">③ OWL 2 RL 추론 (속성 체인,</text><text x="494" y="178">   역속성, 정의 클래스, 일관성)</text><text x="494" y="202">④ SPARQL 규칙 37개</text><text x="494" y="220">   근거: NCP 공식 가이드·API</text><text x="494" y="244">⑤ 결과도 RDF(ValidationResult)</text><text x="494" y="268">   → 근거 트리 (XAI)</text>
<text x="794" y="92">정상 / 규칙 위반</text><text x="794" y="112">정보 부족 (OWA: 없음≠거짓)</text><text x="794" y="132">해당 없음 (+ 권고)</text>
<text x="794" y="250">판정·주장·자원 이름 대조</text><text x="794" y="268">추측 표현·타 클라우드 용어</text><text x="794" y="286">→ 불일치면 거부, 템플릿</text>
<text x="1024" y="160">구성도·결과 목록</text><text x="1024" y="180">통신 경로 진단</text><text x="1024" y="200">장애 보고서·검토 결과서</text><text x="1024" y="220">RDF 내보내기</text></g></svg>`;
function renderGuide() {
  $('arch').innerHTML = ARCH_SVG;
  $('rules-table').innerHTML = `<thead><tr><th>규칙</th><th>분류</th><th>내용</th><th>근거 수준</th><th>검증 방식</th><th>근거 문서</th></tr></thead><tbody>${state.kb.order.map(id => { const m = state.kb.meta.get(id); return `<tr><td><b>${esc(m.label)}</b></td><td>${esc(m.category)}</td><td>${esc(m.text)}</td><td>${esc(m.basis)}</td><td>${esc(m.checkedBy)}</td><td><a href="${esc(m.docUrl)}" target="_blank" rel="noopener">${esc(m.docUrl.replace('https://', ''))}</a></td></tr>`; }).join('')}</tbody>`;
}

// ---------------------------------------------------------------- 파일
async function saveFile(name, text, mime = 'text/plain') {
  try { const d = await window.claude?.use?.('downloads'); if (d) { await d.save({ filename: name, data: text }); return; } } catch (e) { if (e && e.code && e.code !== 'unavailable') { toast('저장이 취소되었습니다'); return; } }
  try { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: mime + ';charset=utf-8' })); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); }
  catch { copy(text); toast('다운로드를 할 수 없어 클립보드에 복사했습니다'); }
}
async function copy(text) { try { await navigator.clipboard.writeText(text); toast('복사했습니다'); } catch { toast('복사할 수 없습니다. 텍스트를 직접 선택해 주세요'); } }
function toast(msg) { let t = $('toast'); if (!t) { t = document.createElement('div'); t.id = 'toast'; t.style.cssText = 'position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--ink);color:var(--bg);padding:10px 16px;border-radius:8px;z-index:20;font-size:14px'; document.body.appendChild(t); } t.textContent = msg; t.hidden = false; clearTimeout(t._h); t._h = setTimeout(() => t.hidden = true, 2200); }

// ---------------------------------------------------------------- 이벤트
function bind() {
  addEventListener('hashchange', route);
  $('scenario').onchange = () => { const v = $('scenario').value; if (v === 'custom') return; state.scenario = v; state.config = clone(state.scenarios[v]); state.selected = null; state.testRows = state.testRows; $('ask-out').innerHTML = ''; $('diag-out').innerHTML = ''; revalidate(true); };
  $('btn-load').onclick = () => $('file').click();
  $('file').onchange = async () => { const f = $('file').files[0]; if (!f) return; try { const c = JSON.parse(await f.text()); state.config = c; state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(true); toast('불러왔습니다: ' + f.name); } catch (e) { toast('JSON을 읽을 수 없습니다: ' + e.message); } $('file').value = ''; };
  $('btn-save').onclick = () => saveFile(((state.config.meta?.name || 'config').replace(/[^\w가-힣-]+/g, '_')) + '.json', JSON.stringify(state.config, null, 2), 'application/json');
  $('btn-report').onclick = () => saveFile('NCP-VPC-검토결과서.md', reviewReportMarkdown(state.report, state.config, state.kb), 'text/markdown');
  $('show-flows').onchange = renderTopo;
  document.addEventListener('click', e => {
    const f = e.target.closest('[data-filter]'); if (f) { state.filter = f.dataset.filter === state.filter && f.classList.contains('chip-f') ? 'all' : f.dataset.filter; renderFilters(); renderResults(); if (f.classList.contains('kpi')) $('filters').scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
    const n = e.target.closest('.topo [data-iri]'); if (n) { state.selected = n.dataset.iri; renderTopo(); renderSide(state.selected); return; }
    const add = e.target.closest('[data-add]'); if (add) { const k = add.dataset.add; state.config[k] = state.config[k] || []; state.config[k].push(blankRow(k, state.config)); state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(true); document.getElementById('ed-' + k)?.scrollIntoView({ block: 'start' }); return; }
    const del = e.target.closest('[data-del]'); if (del) { const [k, i] = del.dataset.del.split(':'); state.config[k].splice(Number(i), 1); state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(true); return; }
    const jump = e.target.closest('[data-jump]'); if (jump) { e.preventDefault(); document.getElementById(jump.dataset.jump)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
    const ex = e.target.closest('[data-ex]'); if (ex) { $('ask-q').value = ex.dataset.ex; ask(ex.dataset.ex); return; }
  });
  document.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.closest?.('.topo [data-iri]')) { e.preventDefault(); e.target.closest('.topo [data-iri]').dispatchEvent(new MouseEvent('click', { bubbles: true })); } });
  document.addEventListener('input', e => {
    if (e.target.id === 'search') { state.search = e.target.value; renderResults(); return; }
    if (e.target.dataset?.f) { applyField(state.config, e.target); scheduleValidate(); return; }
    if (['meta-name', 'meta-region', 'meta-desc'].includes(e.target.id)) { const m = state.config.meta = state.config.meta || {}; m.name = $('meta-name').value; m.region = $('meta-region').value.trim(); m.description = $('meta-desc').value; scheduleValidate(); }
  });
  document.addEventListener('change', e => {
    if (e.target.dataset?.f) { const key = applyField(state.config, e.target); clearTimeout(timer); state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(key === 'id'); }
  });
  $('json-apply').onclick = () => { try { state.config = JSON.parse($('json-ed').value); state.scenario = 'custom'; $('scenario').value = 'custom'; revalidate(true); $('json-msg').textContent = '적용했습니다.'; } catch (e) { $('json-msg').textContent = 'JSON 오류: ' + e.message; } };
  $('ask-form').onsubmit = e => { e.preventDefault(); const q = $('ask-q').value.trim(); if (q) ask(q); };
  $('diag-form').onsubmit = runDiag;
  $('ir-make').onclick = makeIncident; $('ir-copy').onclick = () => copy($('ir-out').textContent); $('ir-dl').onclick = () => saveFile('장애보고서-초안.md', $('ir-out').textContent, 'text/markdown');
  $('q-run').onclick = runSparql;
  $('t-rule').onclick = runRuleTests; $('t-llm').onclick = runLlmTests; $('t-export').onclick = exportTests;
}

const hot = window.claude?.hot;
if (hot && hot.ready) hot.ready(d => boot(d)); else boot(null);
