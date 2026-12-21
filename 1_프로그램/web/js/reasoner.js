// =====================================================================
// reasoner.js - OWL 2 RL 규칙 기반 전방 추론기 (W3C OWL 2 Profiles, 4.3절 규칙의 부분집합)
//
// 구현한 규칙 (이름은 W3C 표 기준)
//   스키마   scm-sco, scm-spo, scm-eqc1, scm-eqp1
//   클래스   cax-sco, cls-hv1, cls-hv2, cls-svf1, cls-svf2, cls-int1, cls-int2, cls-uni, cls-oo
//   속성     prp-dom, prp-rng, prp-spo1, prp-spo2(속성 체인), prp-inv1, prp-inv2, prp-trp, prp-symp
//   일관성   cax-dw, cax-adc(AllDisjointClasses), prp-fp + AllDifferent 충돌
// 추론으로 새로 생긴 트리플마다 {rule, premises} 근거를 기록해 설명(XAI)에 쓴다.
// =====================================================================
import { Graph, NS, RDF_TYPE, isLiteral, isBlank } from './rdf.js';

const T = RDF_TYPE;
const SCO = NS.rdfs + 'subClassOf', SPO = NS.rdfs + 'subPropertyOf';
const DOM = NS.rdfs + 'domain', RNG = NS.rdfs + 'range';
const O = NS.owl;
const K = (s, p, o) => Graph.key(s, p, o);

export const RULE_NAMES = {
  'scm-sco': 'rdfs:subClassOf 전이', 'scm-spo': 'rdfs:subPropertyOf 전이',
  'scm-eqc1': 'owl:equivalentClass → 상호 subClassOf', 'scm-eqp1': 'owl:equivalentProperty → 상호 subPropertyOf',
  'cax-sco': '상위 클래스 상속 (subClassOf)', 'cls-hv1': 'hasValue 제약 → 속성값', 'cls-hv2': '속성값 → hasValue 제약 클래스',
  'cls-svf1': 'someValuesFrom 제약 충족', 'cls-svf2': 'someValuesFrom owl:Thing',
  'cls-int1': 'intersectionOf 모든 구성 클래스 충족', 'cls-int2': 'intersectionOf → 각 구성 클래스',
  'cls-uni': 'unionOf 구성 클래스 중 하나', 'cls-oo': 'oneOf 열거 개체',
  'prp-dom': 'rdfs:domain', 'prp-rng': 'rdfs:range', 'prp-spo1': '상위 속성 (subPropertyOf)',
  'prp-spo2': '속성 체인 (propertyChainAxiom)', 'prp-inv1': '역속성 (inverseOf)', 'prp-inv2': '역속성 (inverseOf)',
  'prp-trp': '전이 속성 (TransitiveProperty)', 'prp-symp': '대칭 속성 (SymmetricProperty)',
};

export function reason(input, { maxRounds = 30 } = {}) {
  const g = input.clone();
  const inconsistencies = [];
  const add = (s, p, o, rule, premises) => {
    if (isLiteral(s)) return false;
    return g.add(s, p, o, { rule, premises });
  };

  // 스키마 정보 수집 (스키마 트리플은 추론 중에 늘어날 수 있으므로 라운드마다 다시 읽는다)
  function schema() {
    const hv = [], svf = [], ints = [], unis = [], chains = [], invs = [], trans = [], symm = [], doms = [], rngs = [], spos = [], scos = [], oneOfs = [];
    for (const [c, , v] of g.match(null, O + 'hasValue', null)) { const p = g.value(c, O + 'onProperty'); if (p) hv.push({ c, p, v }); }
    for (const [c, , d] of g.match(null, O + 'someValuesFrom', null)) { const p = g.value(c, O + 'onProperty'); if (p) svf.push({ c, p, d }); }
    for (const [c, , l] of g.match(null, O + 'intersectionOf', null)) ints.push({ c, list: g.list(l) });
    for (const [c, , l] of g.match(null, O + 'unionOf', null)) unis.push({ c, list: g.list(l) });
    for (const [c, , l] of g.match(null, O + 'oneOf', null)) oneOfs.push({ c, list: g.list(l), l });
    for (const [p, , l] of g.match(null, O + 'propertyChainAxiom', null)) chains.push({ p, list: g.list(l), l });
    for (const [a, , b] of g.match(null, O + 'inverseOf', null)) invs.push({ a, b });
    for (const [p] of g.match(null, T, O + 'TransitiveProperty')) trans.push(p);
    for (const [p] of g.match(null, T, O + 'SymmetricProperty')) symm.push(p);
    for (const [p, , c] of g.match(null, DOM, null)) doms.push({ p, c });
    for (const [p, , c] of g.match(null, RNG, null)) rngs.push({ p, c });
    for (const [a, , b] of g.match(null, SPO, null)) spos.push({ a, b });
    for (const [a, , b] of g.match(null, SCO, null)) scos.push({ a, b });
    return { hv, svf, ints, unis, chains, invs, trans, symm, doms, rngs, spos, scos, oneOfs };
  }

  let rounds = 0;
  while (rounds++ < maxRounds) {
    const before = g.size;
    const S = schema();

    // scm-eqc1 / scm-eqp1
    for (const [a, , b] of g.match(null, O + 'equivalentClass', null)) {
      add(a, SCO, b, 'scm-eqc1', [K(a, O + 'equivalentClass', b)]);
      add(b, SCO, a, 'scm-eqc1', [K(a, O + 'equivalentClass', b)]);
    }
    for (const [a, , b] of g.match(null, O + 'equivalentProperty', null)) {
      add(a, SPO, b, 'scm-eqp1', [K(a, O + 'equivalentProperty', b)]);
      add(b, SPO, a, 'scm-eqp1', [K(a, O + 'equivalentProperty', b)]);
    }
    // scm-sco / scm-spo (전이 폐포)
    for (const { a, b } of S.scos) for (const c of g.objects(b, SCO)) if (a !== c) add(a, SCO, c, 'scm-sco', [K(a, SCO, b), K(b, SCO, c)]);
    for (const { a, b } of S.spos) for (const c of g.objects(b, SPO)) if (a !== c) add(a, SPO, c, 'scm-spo', [K(a, SPO, b), K(b, SPO, c)]);

    // cls-oo
    for (const { c, list, l } of S.oneOfs) for (const x of list) add(x, T, c, 'cls-oo', [K(c, O + 'oneOf', l)]);

    // prp-spo1
    for (const { a, b } of S.spos) for (const [x, , y] of g.match(null, a, null)) add(x, b, y, 'prp-spo1', [K(a, SPO, b), K(x, a, y)]);
    // prp-inv1 / prp-inv2
    for (const { a, b } of S.invs) {
      for (const [x, , y] of g.match(null, a, null)) if (!isLiteral(y)) add(y, b, x, 'prp-inv1', [K(a, O + 'inverseOf', b), K(x, a, y)]);
      for (const [x, , y] of g.match(null, b, null)) if (!isLiteral(y)) add(y, a, x, 'prp-inv2', [K(a, O + 'inverseOf', b), K(x, b, y)]);
    }
    // prp-symp
    for (const p of S.symm) for (const [x, , y] of g.match(null, p, null)) if (!isLiteral(y)) add(y, p, x, 'prp-symp', [K(p, T, O + 'SymmetricProperty'), K(x, p, y)]);
    // prp-trp
    for (const p of S.trans) for (const [x, , y] of g.match(null, p, null)) for (const z of g.objects(y, p)) add(x, p, z, 'prp-trp', [K(p, T, O + 'TransitiveProperty'), K(x, p, y), K(y, p, z)]);
    // prp-spo2 (속성 체인)
    for (const { p, list, l } of S.chains) {
      if (!list.length) continue;
      for (const [x, , y1] of g.match(null, list[0], null)) {
        let frontier = [[y1, [K(x, list[0], y1)]]];
        for (let k = 1; k < list.length; k++) {
          const nx = [];
          for (const [y, prem] of frontier) for (const z of g.objects(y, list[k])) nx.push([z, prem.concat(K(y, list[k], z))]);
          frontier = nx;
        }
        for (const [z, prem] of frontier) add(x, p, z, 'prp-spo2', [K(p, O + 'propertyChainAxiom', l), ...prem]);
      }
    }
    // prp-dom / prp-rng
    for (const { p, c } of S.doms) for (const [x, , y] of g.match(null, p, null)) add(x, T, c, 'prp-dom', [K(p, DOM, c), K(x, p, y)]);
    for (const { p, c } of S.rngs) for (const [x, , y] of g.match(null, p, null)) if (!isLiteral(y)) add(y, T, c, 'prp-rng', [K(p, RNG, c), K(x, p, y)]);

    // cls-hv1 / cls-hv2
    for (const { c, p, v } of S.hv) {
      for (const x of g.subjects(T, c)) add(x, p, v, 'cls-hv1', [K(c, O + 'hasValue', v), K(c, O + 'onProperty', p), K(x, T, c)]);
      for (const x of g.subjects(p, v)) add(x, T, c, 'cls-hv2', [K(c, O + 'hasValue', v), K(c, O + 'onProperty', p), K(x, p, v)]);
    }
    // cls-svf1 / cls-svf2
    for (const { c, p, d } of S.svf) {
      for (const [x, , y] of g.match(null, p, null)) {
        if (d === O + 'Thing') add(x, T, c, 'cls-svf2', [K(c, O + 'someValuesFrom', d), K(c, O + 'onProperty', p), K(x, p, y)]);
        else if (g.has(y, T, d)) add(x, T, c, 'cls-svf1', [K(c, O + 'someValuesFrom', d), K(c, O + 'onProperty', p), K(x, p, y), K(y, T, d)]);
      }
    }
    // cls-int1 / cls-int2
    for (const { c, list } of S.ints) {
      if (!list.length) continue;
      for (const x of g.subjects(T, list[0])) if (list.every(ci => g.has(x, T, ci))) add(x, T, c, 'cls-int1', [K(c, O + 'intersectionOf', g.value(c, O + 'intersectionOf')), ...list.map(ci => K(x, T, ci))]);
      for (const x of g.subjects(T, c)) for (const ci of list) add(x, T, ci, 'cls-int2', [K(c, O + 'intersectionOf', g.value(c, O + 'intersectionOf')), K(x, T, c)]);
    }
    // cls-uni
    for (const { c, list } of S.unis) for (const ci of list) for (const x of g.subjects(T, ci)) add(x, T, c, 'cls-uni', [K(c, O + 'unionOf', g.value(c, O + 'unionOf')), K(x, T, ci)]);
    // cax-sco
    for (const { a, b } of schema().scos) for (const x of g.subjects(T, a)) add(x, T, b, 'cax-sco', [K(a, SCO, b), K(x, T, a)]);

    if (g.size === before) break;
  }

  // ---------- 일관성 검사 ----------
  const seen = new Set();
  const report = (kind, node, message, detail) => {
    const k = kind + node + message; if (seen.has(k)) return; seen.add(k);
    inconsistencies.push({ kind, node, message, detail });
  };
  for (const [a, , b] of g.match(null, O + 'disjointWith', null)) {
    if (isBlank(a) || isBlank(b)) continue;
    for (const x of g.subjects(T, a)) if (g.has(x, T, b)) report('cax-dw', x, `서로소(disjoint) 클래스 ${g.label(a)} 와 ${g.label(b)} 에 동시에 속합니다.`, { a, b });
  }
  for (const [adc] of g.match(null, T, O + 'AllDisjointClasses')) {
    const ms = g.list(g.value(adc, O + 'members'));
    for (let i = 0; i < ms.length; i++) for (let j = i + 1; j < ms.length; j++)
      for (const x of g.subjects(T, ms[i])) if (g.has(x, T, ms[j])) report('cax-adc', x, `서로소 클래스 ${g.label(ms[i])} 와 ${g.label(ms[j])} 에 동시에 속합니다. (예: 한 ID가 두 종류의 자원으로 쓰임)`, { a: ms[i], b: ms[j] });
  }
  // prp-fp + AllDifferent: 함수형 속성에 서로 다르다고 선언된 두 값이 있으면 모순
  const different = new Set();
  for (const [ad] of g.match(null, T, O + 'AllDifferent')) {
    const ms = g.list(g.value(ad, O + 'distinctMembers') || g.value(ad, O + 'members'));
    for (const a of ms) for (const b of ms) if (a !== b) different.add(a + '|' + b);
  }
  for (const [p] of g.match(null, T, O + 'FunctionalProperty')) {
    for (const [x] of g.match(null, p, null)) {
      const vs = g.objects(x, p);
      if (vs.length < 2) continue;
      for (let i = 0; i < vs.length; i++) for (let j = i + 1; j < vs.length; j++)
        if (different.has(vs[i] + '|' + vs[j]) || (isLiteral(vs[i]) && isLiteral(vs[j])))
          report('prp-fp', x, `함수형 속성 ${g.label(p)} 에 서로 다른 값 ${g.label(vs[i])}, ${g.label(vs[j])} 이(가) 있습니다.`, { p });
    }
  }
  return { graph: g, inconsistencies, rounds };
}

// 추론된 트리플의 근거를 트리로 펼친다 (설명 가능성)
export function explain(g, s, p, o, depth = 0, maxDepth = 6, seen = new Set()) {
  const key = Graph.key(s, p, o);
  const j = g.just.get(key);
  const node = { triple: [s, p, o], asserted: !j, rule: j ? j.rule : null, children: [] };
  if (!j || depth >= maxDepth || seen.has(key)) return node;
  seen.add(key);
  for (const pk of j.premises) {
    const [a, b, c] = Graph.unkey(pk);
    node.children.push(explain(g, a, b, c, depth + 1, maxDepth, seen));
  }
  return node;
}
