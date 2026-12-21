// =====================================================================
// validator.js - 검증 파이프라인
//   ① 구성안 → RDF (model.js)  ② SHACL 구조 검증(추론 전, 닫힌 세계 검사)
//   ③ OWL 2 RL 추론 + 일관성 검사  ④ SPARQL 설계 규칙 실행  ⑤ 4가지 판정으로 정리
//   판정: PASS(정상) / VIOLATION(규칙 위반) / INSUFFICIENT(정보 부족) / NOT_APPLICABLE(해당 없음)
// =====================================================================
import { Graph, NS, RDF_TYPE, parseTurtle, literal, lexical, isIRI, toTurtle } from './rdf.js';
import { reason } from './reasoner.js';
import { QueryEngine, parseQuery } from './sparql.js';
import { validateShacl } from './shacl.js';
import { liftConfig } from './model.js';

const N = NS.ncp;
export const STATUS = {
  PASS: { key: 'PASS', ko: '정상', iri: N + 'PASS' },
  VIOLATION: { key: 'VIOLATION', ko: '규칙 위반', iri: N + 'VIOLATION' },
  INSUFFICIENT: { key: 'INSUFFICIENT', ko: '정보 부족', iri: N + 'INSUFFICIENT' },
  NOT_APPLICABLE: { key: 'NOT_APPLICABLE', ko: '해당 없음', iri: N + 'NOT_APPLICABLE' },
};
const RANK = { VIOLATION: 3, INSUFFICIENT: 2, PASS: 1, NOT_APPLICABLE: 0 };

// ---------------------------------------------------------------- 규칙 파일 해석
export function parseRuleFile(text) {
  const lines = text.split(/\r?\n/);
  let prefixes = ''; const blocks = []; let cur = null; let inPrefix = false;
  for (const line of lines) {
    if (line.startsWith('#@prefixes')) { inPrefix = true; cur = null; continue; }
    const m = /^#@rule\s+(\S+)\s+(target|missing|violation|advisory|pass)\s*$/.exec(line);
    if (m) { inPrefix = false; cur = { rule: m[1], kind: m[2], msg: '', na: '', query: '' }; blocks.push(cur); continue; }
    if (inPrefix) { if (/^PREFIX/i.test(line)) prefixes += line + '\n'; continue; }
    if (!cur) continue;
    const mm = /^#@msg\s+(.*)$/.exec(line); if (mm) { cur.msg = mm[1]; continue; }
    const na = /^#@na\s+(.*)$/.exec(line); if (na) { cur.na = na[1]; continue; }
    if (line.startsWith('#')) continue;
    cur.query += line + '\n';
  }
  for (const b of blocks) { b.query = (prefixes + b.query).trim(); b.parsed = parseQuery(b.query); }
  const byRule = new Map();
  for (const b of blocks) { if (!byRule.has(b.rule)) byRule.set(b.rule, []); byRule.get(b.rule).push(b); }
  return { prefixes, blocks, byRule };
}

// ---------------------------------------------------------------- 지식 적재
export function loadKnowledge({ ontologyTtl, shapesTtl, rulesText }) {
  const tbox = parseTurtle(ontologyTtl, new Graph(), { bnodePrefix: 'o' });
  const shapes = parseTurtle(shapesTtl, new Graph(), { bnodePrefix: 's' });
  const rules = parseRuleFile(rulesText);
  const meta = new Map();
  for (const r of tbox.subjects(RDF_TYPE, N + 'ValidationRule')) {
    const id = r.replace(N, '');
    const v = p => lexical(tbox.value(r, N + p) || '');
    meta.set(id, { id, iri: r, label: tbox.label(r), category: v('ruleCategory'), text: v('ruleText'), fix: v('fixHint'), docUrl: v('docUrl'), docNote: v('docNote'), basis: v('basis'), checkedBy: v('checkedBy') });
  }
  const order = [...meta.keys()].sort((a, b) => (a[0] === 'C') - (b[0] === 'C') || Number(a.slice(1)) - Number(b.slice(1)));
  return { tbox, shapes, rules, meta, order, ontologyTtl, shapesTtl, rulesText };
}

const fill = (tpl, row, g) => tpl.replace(/\{(\w+)\}/g, (_, k) => {
  const v = row[k]; if (v === undefined) return '?';
  return isIRI(v) ? g.label(v) : lexical(v);
});

// ---------------------------------------------------------------- 실행
export function validate(kb, config) {
  const t0 = Date.now();
  const lifted = liftConfig(config);
  const data = new Graph().addAll(kb.tbox).addAll(lifted.graph);

  // ② SHACL (추론 전 그래프: 존재하지 않는 참조가 range 추론으로 '존재하는 것처럼' 바뀌기 전에 검사)
  const shacl = validateShacl(data, kb.shapes);
  const t1 = Date.now();
  // ③ OWL 2 RL 추론
  const { graph: inferred, inconsistencies, rounds } = reason(data);
  const t2 = Date.now();
  // ④ SPARQL 규칙
  const engine = new QueryEngine(inferred);
  const results = []; const queryLog = [];
  const nameOf = iri => inferred.label(iri);
  const kindOf = iri => {
    const id = lexical(inferred.value(iri, N + 'resourceId') || '');
    const e = lifted.index.get(id); if (e) return e.kind;
    if (inferred.has(iri, RDF_TYPE, N + 'Route')) return 'routes';
    if (inferred.has(iri, RDF_TYPE, N + 'Zone')) return 'zones';
    if (inferred.has(iri, RDF_TYPE, N + 'SecurityRule')) return 'rules';
    if (inferred.has(iri, RDF_TYPE, N + 'RouteTable')) return 'routeTables';
    if (inferred.has(iri, RDF_TYPE, N + 'AccessControlGroup')) return 'acgs';
    if (inferred.has(iri, RDF_TYPE, N + 'NetworkAcl')) return 'networkAcls';
    if (inferred.has(iri, RDF_TYPE, N + 'CommunicationRequirement')) return 'flows';
    if (inferred.has(iri, RDF_TYPE, N + 'Configuration')) return 'config';
    return 'other';
  };
  const run = b => {
    const t = Date.now();
    try { const r = engine.execQuery(b.parsed, {}); queryLog.push({ rule: b.rule, kind: b.kind, rows: r.rows.length, ms: Date.now() - t }); return r.rows; }
    catch (e) { queryLog.push({ rule: b.rule, kind: b.kind, error: String(e.message || e) }); return []; }
  };

  for (const ruleId of kb.order) {
    const m = kb.meta.get(ruleId);
    const blocks = kb.rules.byRule.get(ruleId) || [];
    const targetsB = blocks.filter(b => b.kind === 'target');
    const focus = new Map(); // iri -> {violations:[], missing:[], advisories:[], pass:null, bindings:[]}
    const ensure = f => { if (!focus.has(f)) focus.set(f, { violations: [], missing: [], advisories: [], pass: null, bindings: [] }); return focus.get(f); };
    for (const b of targetsB) for (const row of run(b)) if (row.focus) ensure(row.focus);
    const extra = [];
    if (ruleId === 'R06') {
      // SHACL 결과 합치기 (minCount → 정보 부족, 그 밖 → 규칙 위반)
      for (const r of shacl.results) {
        // NCP가 자동으로 만드는 자원(기본 Route Table 등)에는 사용자 이름 규칙을 적용하지 않는다
        if (lexical(inferred.value(r.focusNode, N + 'autoCreated') || '') === 'true') continue;
        const f = ensure(r.focusNode);
        const pathLocal = r.resultPath.split(/[#/]/).pop();
        const dang = inferred.objects(r.focusNode, N + 'dangling').map(lexical);
        if (r.sourceConstraintComponent.endsWith('MinCountConstraintComponent')) {
          if (dang.some(d => d.startsWith(pathLocal + '='))) continue;
          f.missing.push(`[SHACL] ${r.message || r.name + ' 값이 없습니다'}`);
        } else f.violations.push(`[SHACL] ${r.message || r.name}${r.value ? ` (값: ${lexical(r.value)})` : ''} — ${r.detail}`);
      }
      for (const is of lifted.issues) extra.push(is);
    }
    if (ruleId === 'C01') {
      for (const inc of inconsistencies) ensure(inc.node).violations.push(`[OWL ${inc.kind}] ${inc.message}`);
    }
    if (focus.size || extra.length) {
      for (const b of blocks) {
        if (b.kind === 'target') continue;
        for (const row of run(b)) {
          if (!row.focus || !focus.has(row.focus)) continue;
          const f = focus.get(row.focus); const msg = fill(b.msg, row, inferred);
          if (b.kind === 'violation') { if (!f.violations.includes(msg)) f.violations.push(msg); f.bindings.push(row); }
          else if (b.kind === 'missing') { if (!f.missing.includes(msg)) f.missing.push(msg); }
          else if (b.kind === 'advisory') { if (!f.advisories.includes(msg)) f.advisories.push(msg); }
          else if (b.kind === 'pass' && f.pass === null) f.pass = msg;
        }
      }
    }
    if (ruleId === 'C01' && !focus.size) {
      results.push(mkResult(m, 'PASS', NS.cfg + '_configuration', '구성안 전체', 'config', ['모순 없음 (서로소 클래스·함수형 속성 충돌 없음)'], []));
      continue;
    }
    if (!focus.size && !extra.length) {
      const na = (targetsB[0] && targetsB[0].na) || '이 구성안에는 이 규칙을 적용할 대상이 없습니다.';
      results.push(mkResult(m, 'NOT_APPLICABLE', NS.cfg + '_configuration', '구성안 전체', 'config', [na], []));
      continue;
    }
    for (const [iri, f] of focus) {
      const status = f.violations.length ? 'VIOLATION' : f.missing.length ? 'INSUFFICIENT' : 'PASS';
      const msgs = status === 'VIOLATION' ? f.violations.concat(f.missing.map(x => '추가 확인: ' + x)) : status === 'INSUFFICIENT' ? f.missing : [f.pass || '규칙을 만족합니다'];
      results.push(mkResult(m, status, iri, nameOf(iri), kindOf(iri), msgs, f.advisories));
    }
    for (const is of extra) results.push(mkResult(m, is.status, NS.cfg + is.id, is.id, lifted.index.get(is.id)?.kind || 'other', [is.message], []));
  }
  const t3 = Date.now();

  // ⑤ 요약
  const counts = { PASS: 0, VIOLATION: 0, INSUFFICIENT: 0, NOT_APPLICABLE: 0, advisories: 0 };
  const perResource = new Map();
  for (const r of results) {
    counts[r.status]++; counts.advisories += r.advisories.length;
    const cur = perResource.get(r.focus);
    if (!cur || RANK[r.status] > RANK[cur]) perResource.set(r.focus, r.status);
  }
  const inferredCount = inferred.size - data.size;
  return {
    results, counts, perResource, lifted, data, inferred, shacl, inconsistencies, queryLog,
    stats: { asserted: lifted.graph.size, tbox: kb.tbox.size, inferred: inferredCount, total: inferred.size, rounds, rules: kb.order.length, queries: queryLog.length, ms: { shacl: t1 - t0, reason: t2 - t1, sparql: t3 - t2, total: t3 - t0 } },
  };
}

function mkResult(m, status, focus, focusName, focusKind, messages, advisories) {
  return { ruleId: m.id, ruleLabel: m.label, category: m.category, status, statusKo: STATUS[status].ko, focus, focusName, focusKind, messages, advisories,
    docUrl: m.docUrl, docNote: m.docNote, fix: m.fix, basis: m.basis, checkedBy: m.checkedBy, ruleText: m.text };
}

// 검증 결과를 RDF로 (ncp:ValidationResult) - 결과도 SPARQL로 질의할 수 있다
export function resultsGraph(report) {
  const g = new Graph(); let n = 0;
  for (const r of report.results) {
    const s = NS.cfg + '_result_' + (++n);
    g.add(s, RDF_TYPE, N + 'ValidationResult');
    g.add(s, N + 'resultOf', N + r.ruleId);
    g.add(s, N + 'focusNode', r.focus);
    g.add(s, N + 'status', STATUS[r.status].iri);
    for (const msg of r.messages) g.add(s, N + 'message', literal(msg, '@ko'));
  }
  return g;
}

export function exportKG(report, which = 'inferred') {
  const g = which === 'asserted' ? report.lifted.graph : report.inferred;
  // 추론 포함 내보내기: 구성안 자원(cfg:)에 대한 입력·추론 트리플만 (TBox와 제약용 빈 노드 제외)
  const filter = which === 'inferred' ? ([s, p, o]) => s.startsWith(NS.cfg) && !o.startsWith('_:') : null;
  return toTurtle(g, { rdf: NS.rdf, rdfs: NS.rdfs, owl: NS.owl, xsd: NS.xsd, ncp: NS.ncp, cfg: NS.cfg }, filter);
}
