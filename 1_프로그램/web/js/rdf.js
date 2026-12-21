// =====================================================================
// rdf.js - RDF 용어 표현, Turtle 파서, 트리플 저장소(Graph), Turtle 직렬화
//
// 용어(term)는 문자열 하나로 표현한다.
//   IRI        : 전체 IRI 문자열            예) http://csv.example.org/ncp#VPC
//   빈 노드     : "_:" 로 시작               예) _:b12
//   리터럴      : 큰따옴표로 시작            예) "10.0.0.0/16"  "24"^^http://www.w3.org/2001/XMLSchema#integer  "공인"@ko
// =====================================================================

export const NS = {
  rdf: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
  rdfs: 'http://www.w3.org/2000/01/rdf-schema#',
  owl: 'http://www.w3.org/2002/07/owl#',
  xsd: 'http://www.w3.org/2001/XMLSchema#',
  sh: 'http://www.w3.org/ns/shacl#',
  dcterms: 'http://purl.org/dc/terms/',
  ncp: 'http://csv.example.org/ncp#',
  cfg: 'http://csv.example.org/cfg#',
  shp: 'http://csv.example.org/shapes#',
};
export const RDF_TYPE = NS.rdf + 'type';
export const RDF_FIRST = NS.rdf + 'first';
export const RDF_REST = NS.rdf + 'rest';
export const RDF_NIL = NS.rdf + 'nil';

const XSD_STRING = NS.xsd + 'string';
const NUMERIC_TYPES = new Set(['integer', 'decimal', 'double', 'float', 'long', 'int', 'short',
  'nonNegativeInteger', 'positiveInteger', 'negativeInteger', 'nonPositiveInteger', 'unsignedInt', 'unsignedLong']
  .map(t => NS.xsd + t));

// ---------- 용어 도우미 ----------
export const isLiteral = t => typeof t === 'string' && t.charCodeAt(0) === 34; // "
export const isBlank = t => typeof t === 'string' && t.startsWith('_:');
export const isIRI = t => typeof t === 'string' && !isLiteral(t) && !isBlank(t);

export function literal(value, datatypeOrLang) {
  const lex = String(value);
  if (!datatypeOrLang) return '"' + lex + '"';
  if (datatypeOrLang.startsWith('@')) return '"' + lex + '"' + datatypeOrLang;
  if (datatypeOrLang === XSD_STRING) return '"' + lex + '"';
  return '"' + lex + '"^^' + datatypeOrLang;
}
export const intLit = n => literal(Math.trunc(n), NS.xsd + 'integer');
export const longLit = n => literal(Math.trunc(n), NS.xsd + 'long');
export const boolLit = b => literal(b ? 'true' : 'false', NS.xsd + 'boolean');

export function litParts(t) {
  const end = t.lastIndexOf('"');
  const lex = t.slice(1, end);
  const rest = t.slice(end + 1);
  if (rest.startsWith('@')) return { lex, lang: rest.slice(1), datatype: NS.rdf + 'langString' };
  if (rest.startsWith('^^')) return { lex, lang: '', datatype: rest.slice(2) };
  return { lex, lang: '', datatype: XSD_STRING };
}
export function lexical(t) {
  if (t === undefined || t === null) return '';
  return isLiteral(t) ? litParts(t).lex : t;
}
export function isNumericLit(t) { return isLiteral(t) && NUMERIC_TYPES.has(litParts(t).datatype); }
export function jsValue(t) {
  if (!isLiteral(t)) return t;
  const { lex, datatype } = litParts(t);
  if (NUMERIC_TYPES.has(datatype)) return Number(lex);
  if (datatype === NS.xsd + 'boolean') return lex === 'true' || lex === '1';
  return lex;
}

// 접두어로 줄인 이름 (화면 표시용)
export function shorten(t, prefixes = NS) {
  if (!t) return '';
  if (isLiteral(t)) {
    const { lex, lang, datatype } = litParts(t);
    if (lang) return '"' + lex + '"@' + lang;
    if (datatype === XSD_STRING) return '"' + lex + '"';
    return '"' + lex + '"^^' + shorten(datatype, prefixes);
  }
  if (isBlank(t)) return t;
  for (const [p, ns] of Object.entries(prefixes)) {
    if (t.startsWith(ns)) {
      const local = t.slice(ns.length);
      if (/^[A-Za-z_][\w.\-]*$/.test(local) && !local.endsWith('.')) return p + ':' + local;
    }
  }
  return '<' + t + '>';
}

// =====================================================================
// Graph: 세 가지 색인(spo, pos, osp)을 가진 트리플 저장소
// =====================================================================
export class Graph {
  constructor() {
    this.spo = new Map(); this.pos = new Map(); this.osp = new Map();
    this.size = 0;
    this.just = new Map();   // 추론된 트리플의 근거: key -> {rule, premises:[key...]}
  }
  static key(s, p, o) { return s + '\u0001' + p + '\u0001' + o; }
  static unkey(k) { return k.split('\u0001'); }

  _ins(idx, a, b, c) {
    let m = idx.get(a); if (!m) { m = new Map(); idx.set(a, m); }
    let st = m.get(b); if (!st) { st = new Set(); m.set(b, st); }
    if (st.has(c)) return false; st.add(c); return true;
  }
  _del(idx, a, b, c) {
    const m = idx.get(a); if (!m) return; const st = m.get(b); if (!st) return;
    st.delete(c); if (!st.size) m.delete(b); if (!m.size) idx.delete(a);
  }
  has(s, p, o) { const m = this.spo.get(s); if (!m) return false; const st = m.get(p); return !!st && st.has(o); }
  add(s, p, o, justification) {
    if (!this._ins(this.spo, s, p, o)) return false;
    this._ins(this.pos, p, o, s); this._ins(this.osp, o, s, p);
    this.size++;
    if (justification) this.just.set(Graph.key(s, p, o), justification);
    return true;
  }
  delete(s, p, o) {
    if (!this.has(s, p, o)) return false;
    this._del(this.spo, s, p, o); this._del(this.pos, p, o, s); this._del(this.osp, o, s, p);
    this.size--; this.just.delete(Graph.key(s, p, o)); return true;
  }
  addAll(other) { for (const [s, p, o] of other.triples()) this.add(s, p, o, other.just.get(Graph.key(s, p, o))); return this; }
  clone() { return new Graph().addAll(this); }
  isInferred(s, p, o) { return this.just.has(Graph.key(s, p, o)); }

  *triples() {
    for (const [s, pm] of this.spo) for (const [p, os] of pm) for (const o of os) yield [s, p, o];
  }
  // s, p, o 중 null 은 와일드카드
  match(s, p, o) {
    const out = [];
    if (s != null) {
      const pm = this.spo.get(s); if (!pm) return out;
      if (p != null) {
        const os = pm.get(p); if (!os) return out;
        if (o != null) { if (os.has(o)) out.push([s, p, o]); return out; }
        for (const x of os) out.push([s, p, x]); return out;
      }
      if (o != null) { const sm = this.osp.get(o); const ps = sm && sm.get(s); if (ps) for (const x of ps) out.push([s, x, o]); return out; }
      for (const [pp, os] of pm) for (const x of os) out.push([s, pp, x]); return out;
    }
    if (p != null) {
      const om = this.pos.get(p); if (!om) return out;
      if (o != null) { const ss = om.get(o); if (ss) for (const x of ss) out.push([x, p, o]); return out; }
      for (const [oo, ss] of om) for (const x of ss) out.push([x, p, oo]); return out;
    }
    if (o != null) {
      const sm = this.osp.get(o); if (!sm) return out;
      for (const [ss, ps] of sm) for (const x of ps) out.push([ss, x, o]); return out;
    }
    for (const t of this.triples()) out.push(t);
    return out;
  }
  objects(s, p) { const pm = this.spo.get(s); const os = pm && pm.get(p); return os ? [...os] : []; }
  subjects(p, o) { const om = this.pos.get(p); const ss = om && om.get(o); return ss ? [...ss] : []; }
  value(s, p) { const os = this.objects(s, p); return os.length ? os[0] : undefined; }
  // RDF 리스트 (rdf:first / rdf:rest) 읽기
  list(head) {
    const out = []; let cur = head; let guard = 0;
    while (cur && cur !== RDF_NIL && guard++ < 10000) {
      const f = this.value(cur, RDF_FIRST); if (f !== undefined) out.push(f);
      cur = this.value(cur, RDF_REST);
    }
    return out;
  }
  // 라벨 (한국어 우선)
  label(t) {
    const ls = this.objects(t, NS.rdfs + 'label');
    if (!ls.length) return isIRI(t) ? shorten(t).replace(/^cfg:/, '') : lexical(t);
    const ko = ls.find(l => litParts(l).lang === 'ko');
    return lexical(ko || ls[0]);
  }
}

// =====================================================================
// Turtle 파서 (W3C Turtle 1.1 의 실무 부분집합)
//   지원: @prefix/@base/PREFIX/BASE, IRI, 접두어 이름, a, 문자열("..." '...' """...""" '''...'''),
//         언어 태그, ^^데이터타입, 정수/소수/실수, true/false, ; , . , [ ] 빈 노드, ( ) 컬렉션, 주석
// =====================================================================
export class TurtleError extends Error {}

function tokenizeTurtle(src) {
  const toks = []; let i = 0; const n = src.length; let line = 1;
  const push = (type, value) => toks.push({ type, value, line });
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
    if (c === '#') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '<') {
      const j = src.indexOf('>', i);
      if (j < 0) throw new TurtleError(`줄 ${line}: IRI가 닫히지 않았습니다`);
      push('IRI', src.slice(i + 1, j)); i = j + 1; continue;
    }
    if (c === '"' || c === "'") {
      const long = src.startsWith(c.repeat(3), i);
      const q = long ? c.repeat(3) : c; i += q.length; let s = '';
      while (true) {
        if (i >= n) throw new TurtleError(`줄 ${line}: 문자열이 닫히지 않았습니다`);
        if (src.startsWith(q, i)) { i += q.length; break; }
        const ch = src[i];
        if (ch === '\\') {
          const e = src[i + 1]; const map = { t: '\t', n: '\n', r: '\r', b: '\b', f: '\f', '"': '"', "'": "'", '\\': '\\' };
          if (e === 'u') { s += String.fromCharCode(parseInt(src.substr(i + 2, 4), 16)); i += 6; continue; }
          if (e === 'U') { s += String.fromCodePoint(parseInt(src.substr(i + 2, 8), 16)); i += 10; continue; }
          s += map[e] ?? e; i += 2; continue;
        }
        if (ch === '\n') { if (!long) throw new TurtleError(`줄 ${line}: 문자열 안에 줄바꿈이 있습니다`); line++; }
        s += ch; i++;
      }
      push('STRING', s); continue;
    }
    if (c === '@') {
      const m = /^@([A-Za-z]+(?:-[A-Za-z0-9]+)*)/.exec(src.slice(i));
      if (!m) throw new TurtleError(`줄 ${line}: 잘못된 @ 표기`);
      const w = m[1];
      if (w === 'prefix' || w === 'base') push('@' + w, w); else push('LANG', w.toLowerCase());
      i += m[0].length; continue;
    }
    if (c === '^' && src[i + 1] === '^') { push('^^', '^^'); i += 2; continue; }
    if ('.;,[]()'.includes(c)) {
      // 숫자 소수점과 구분
      if (c === '.' && /[0-9]/.test(src[i + 1] || '') && /[\s(\[,;]/.test(src[i - 1] || ' ')) { /* .5 같은 수 */ }
      else { push(c, c); i++; continue; }
    }
    const num = /^[+-]?(?:[0-9]+\.[0-9]+(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?|[0-9]+[eE][+-]?[0-9]+|[0-9]+)/.exec(src.slice(i, i + 64));
    if (num && !/[A-Za-z_:]/.test(src[i + num[0].length] || '')) {
      const v = num[0];
      const type = /[eE]/.test(v) ? 'double' : v.includes('.') ? 'decimal' : 'integer';
      push('NUMBER', { v, type }); i += v.length; continue;
    }
    if (c === '_' && src[i + 1] === ':') {
      const m = /^_:([A-Za-z0-9_][\w.\-]*)/.exec(src.slice(i));
      let name = m[1]; while (name.endsWith('.')) name = name.slice(0, -1);
      push('BNODE', name); i += 2 + name.length; continue;
    }
    const m = /^([A-Za-z][\w.\-]*)?:((?:[\w\-:%]|\.(?=[\w\-:%]))*)/u.exec(src.slice(i));
    if (m) { push('PNAME', { prefix: m[1] || '', local: m[2] }); i += m[0].length; continue; }
    const w = /^[A-Za-z]+/.exec(src.slice(i));
    if (w) {
      const word = w[0];
      if (word === 'a') push('A', 'a');
      else if (word === 'true' || word === 'false') push('BOOL', word);
      else if (/^prefix$/i.test(word)) push('PREFIX', word);
      else if (/^base$/i.test(word)) push('BASE', word);
      else throw new TurtleError(`줄 ${line}: 알 수 없는 낱말 '${word}'`);
      i += word.length; continue;
    }
    throw new TurtleError(`줄 ${line}: 알 수 없는 문자 '${c}'`);
  }
  push('EOF', null);
  return toks;
}

export function parseTurtle(src, graph = new Graph(), opts = {}) {
  const toks = tokenizeTurtle(src);
  const prefixes = Object.assign({}, opts.prefixes || {});
  let base = opts.base || '';
  let pos = 0; let bn = opts.bnodeCounter || { n: 0 };
  const bprefix = opts.bnodePrefix || 'b';
  const bnodeMap = new Map();
  const peek = () => toks[pos];
  const next = () => toks[pos++];
  const expect = type => { const t = next(); if (t.type !== type) throw new TurtleError(`줄 ${t.line}: '${type}' 이(가) 필요하지만 '${t.type}' 이(가) 있습니다`); return t; };
  const newBnode = () => '_:' + bprefix + (++bn.n);
  const resolve = iri => (/^[A-Za-z][\w+.-]*:/.test(iri) || !base) ? iri : base + iri;
  const pname = t => {
    const ns = prefixes[t.value.prefix];
    if (ns === undefined) throw new TurtleError(`줄 ${t.line}: 정의되지 않은 접두어 '${t.value.prefix}:'`);
    return ns + t.value.local.replace(/\\(.)/g, '$1');
  };

  function iriOrPname() {
    const t = next();
    if (t.type === 'IRI') return resolve(t.value);
    if (t.type === 'PNAME') return pname(t);
    throw new TurtleError(`줄 ${t.line}: IRI가 필요합니다`);
  }
  function blankNodePropertyList() {
    expect('['); const b = newBnode();
    if (peek().type !== ']') predicateObjectList(b);
    expect(']'); return b;
  }
  function collection() {
    expect('('); const items = [];
    while (peek().type !== ')') items.push(object());
    expect(')');
    if (!items.length) return RDF_NIL;
    const head = newBnode(); let cur = head;
    items.forEach((it, k) => {
      graph.add(cur, RDF_FIRST, it);
      const nx = k === items.length - 1 ? RDF_NIL : newBnode();
      graph.add(cur, RDF_REST, nx); cur = nx;
    });
    return head;
  }
  function object() {
    const t = peek();
    switch (t.type) {
      case 'IRI': case 'PNAME': return iriOrPname();
      case 'BNODE': next(); { if (!bnodeMap.has(t.value)) bnodeMap.set(t.value, newBnode()); return bnodeMap.get(t.value); }
      case '[': return blankNodePropertyList();
      case '(': return collection();
      case 'BOOL': next(); return boolLit(t.value === 'true');
      case 'NUMBER': next(); return literal(t.value.v, NS.xsd + t.value.type);
      case 'STRING': {
        next(); const s = t.value;
        if (peek().type === 'LANG') return literal(s, '@' + next().value);
        if (peek().type === '^^') { next(); return literal(s, iriOrPname()); }
        return literal(s);
      }
      default: throw new TurtleError(`줄 ${t.line}: 객체(object)가 와야 할 자리입니다 ('${t.type}')`);
    }
  }
  function verb() {
    const t = peek();
    if (t.type === 'A') { next(); return RDF_TYPE; }
    return iriOrPname();
  }
  function predicateObjectList(subj) {
    while (true) {
      const p = verb();
      while (true) { graph.add(subj, p, object()); if (peek().type === ',') { next(); continue; } break; }
      if (peek().type === ';') {
        while (peek().type === ';') next();
        const t = peek().type;
        if (t === '.' || t === ']' || t === 'EOF') return;
        continue;
      }
      return;
    }
  }
  while (peek().type !== 'EOF') {
    const t = peek();
    if (t.type === '@prefix' || t.type === 'PREFIX') {
      next(); const pn = expect('PNAME'); const iri = expect('IRI').value;
      prefixes[pn.value.prefix] = resolve(iri);
      if (t.type === '@prefix') expect('.');
      continue;
    }
    if (t.type === '@base' || t.type === 'BASE') {
      next(); base = resolve(expect('IRI').value); if (t.type === '@base') expect('.'); continue;
    }
    let subj;
    if (t.type === '[') {
      subj = blankNodePropertyList();
      if (peek().type !== '.') predicateObjectList(subj);
    } else {
      if (t.type === '(') subj = collection();
      else if (t.type === 'BNODE') { next(); if (!bnodeMap.has(t.value)) bnodeMap.set(t.value, newBnode()); subj = bnodeMap.get(t.value); }
      else subj = iriOrPname();
      predicateObjectList(subj);
    }
    expect('.');
  }
  graph.prefixes = Object.assign(graph.prefixes || {}, prefixes);
  return graph;
}

// =====================================================================
// Turtle 직렬화 (내보내기용)
// =====================================================================
function termToTurtle(t, prefixes) {
  if (isBlank(t)) return t;
  if (isLiteral(t)) {
    const { lex, lang, datatype } = litParts(t);
    const esc = '"' + lex.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
    if (lang) return esc + '@' + lang;
    if (datatype === XSD_STRING) return esc;
    if (datatype === NS.xsd + 'integer' && /^-?\d+$/.test(lex)) return lex;
    if (datatype === NS.xsd + 'boolean') return lex;
    return esc + '^^' + termToTurtle(datatype, prefixes);
  }
  if (t === RDF_TYPE) return 'a';
  const s = shorten(t, prefixes);
  return s;
}
export function toTurtle(graph, prefixes = NS, filter = null) {
  const lines = Object.entries(prefixes).map(([p, ns]) => `@prefix ${p}: <${ns}> .`);
  lines.push('');
  const bySubj = new Map();
  for (const tr of graph.triples()) {
    if (filter && !filter(tr)) continue;
    const [s] = tr; if (!bySubj.has(s)) bySubj.set(s, []); bySubj.get(s).push(tr);
  }
  for (const [s, trs] of bySubj) {
    const byP = new Map();
    for (const [, p, o] of trs) { if (!byP.has(p)) byP.set(p, []); byP.get(p).push(o); }
    const parts = [...byP].map(([p, os]) => `    ${termToTurtle(p, prefixes)} ${os.map(o => termToTurtle(o, prefixes)).join(' , ')}`);
    lines.push(`${termToTurtle(s, prefixes)}\n${parts.join(' ;\n')} .`);
    lines.push('');
  }
  return lines.join('\n');
}
