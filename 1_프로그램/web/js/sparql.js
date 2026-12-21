// =====================================================================
// sparql.js - SPARQL 1.1 질의 엔진 (SELECT / ASK 부분집합)
//
// 지원: PREFIX, SELECT [DISTINCT] (변수 | (식 AS ?v) | *), ASK, WHERE { },
//       트리플 패턴(; , a), 속성 경로(/ | ^ * + ?), FILTER, OPTIONAL, UNION, MINUS, BIND, VALUES,
//       하위 SELECT, [NOT] EXISTS, GROUP BY, HAVING, 집계(COUNT SUM MIN MAX SAMPLE GROUP_CONCAT),
//       ORDER BY [ASC|DESC], LIMIT, OFFSET
// 함수: STR LANG DATATYPE BOUND IF COALESCE isIRI isLiteral isBlank STRLEN CONCAT STRSTARTS STRENDS
//       CONTAINS LCASE UCASE REGEX ABS, IN / NOT IN
// =====================================================================
import { NS, RDF_TYPE, literal, intLit, boolLit, isLiteral, isIRI, isBlank, litParts, isNumericLit, lexical } from './rdf.js';

export class SparqlError extends Error {}

const KEYWORDS = new Set(['SELECT', 'ASK', 'DISTINCT', 'REDUCED', 'WHERE', 'FILTER', 'OPTIONAL', 'UNION', 'MINUS', 'BIND', 'AS',
  'GROUP', 'BY', 'HAVING', 'ORDER', 'ASC', 'DESC', 'LIMIT', 'OFFSET', 'PREFIX', 'BASE', 'NOT', 'EXISTS', 'VALUES', 'UNDEF',
  'COUNT', 'SUM', 'MIN', 'MAX', 'AVG', 'SAMPLE', 'GROUP_CONCAT', 'SEPARATOR', 'IN', 'TRUE', 'FALSE']);
const AGGS = new Set(['COUNT', 'SUM', 'MIN', 'MAX', 'AVG', 'SAMPLE', 'GROUP_CONCAT']);

// ---------------------------------------------------------------- 토큰화
function tokenize(src) {
  const toks = []; let i = 0; const n = src.length;
  const push = (t, v) => toks.push({ t, v });
  while (i < n) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '#') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '<') {
      const m = /^<([^<>"{}|^`\\\s]*)>/.exec(src.slice(i));
      if (m) { push('IRI', m[1]); i += m[0].length; continue; }
      if (src[i + 1] === '=') { push('OP', '<='); i += 2; continue; }
      push('OP', '<'); i++; continue;
    }
    if ((c === '?' || c === '$') && /[A-Za-z0-9_]/.test(src[i + 1] || '')) {
      const m = /^[?$]([A-Za-z0-9_]+)/.exec(src.slice(i)); push('VAR', m[1]); i += m[0].length; continue;
    }
    if (c === '"' || c === "'") {
      const long = src.startsWith(c.repeat(3), i); const q = long ? c.repeat(3) : c; i += q.length; let s = '';
      while (i < n && !src.startsWith(q, i)) {
        if (src[i] === '\\') { const e = src[i + 1]; s += ({ n: '\n', t: '\t', r: '\r', '"': '"', "'": "'", '\\': '\\' })[e] ?? e; i += 2; continue; }
        s += src[i++];
      }
      if (i >= n) throw new SparqlError('문자열이 닫히지 않았습니다');
      i += q.length; push('STR', s); continue;
    }
    if (c === '@') { const m = /^@([A-Za-z]+(?:-[A-Za-z0-9]+)*)/.exec(src.slice(i)); push('LANG', m[1]); i += m[0].length; continue; }
    const two = src.substr(i, 2);
    if (['&&', '||', '!=', '>=', '^^'].includes(two)) { push(two === '^^' ? '^^' : 'OP', two); i += 2; continue; }
    if ('{}().;,*=><!+-/|^?'.includes(c)) {
      if ((c === '+' || c === '-') && /[0-9]/.test(src[i + 1] || '')) {
        const prev = toks[toks.length - 1];
        const unaryCtx = !prev || (prev.t === 'P' && '(,{'.includes(prev.v)) || prev.t === 'OP' || (prev.t === 'KW' && ['FILTER', 'BIND', 'HAVING'].includes(prev.v));
        if (unaryCtx) { const m = /^[+-][0-9]+(\.[0-9]+)?/.exec(src.slice(i)); push('NUM', m[0]); i += m[0].length; continue; }
      }
      if ('=<>!'.includes(c)) push('OP', c); else push('P', c);
      i++; continue;
    }
    const num = /^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(src.slice(i));
    if (num) { push('NUM', num[0]); i += num[0].length; continue; }
    const pn = /^([A-Za-z][\w\-.]*)?:((?:[\w\-:%]|\.(?=[\w\-:%]))*)/.exec(src.slice(i));
    if (pn) { push('PN', { prefix: pn[1] || '', local: pn[2] }); i += pn[0].length; continue; }
    const w = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
    if (w) {
      const up = w[0].toUpperCase();
      if (w[0] === 'a') push('A', 'a');
      else if (KEYWORDS.has(up)) push('KW', up);
      else push('FN', up);
      i += w[0].length; continue;
    }
    throw new SparqlError(`알 수 없는 문자 '${c}'`);
  }
  push('EOF', null);
  return toks;
}

// ---------------------------------------------------------------- 구문 분석
export function parseQuery(src, defaultPrefixes = {}) {
  const toks = tokenize(src); let pos = 0;
  const prefixes = Object.assign({}, defaultPrefixes);
  let bcount = 0;
  const peek = (k = 0) => toks[pos + k];
  const next = () => toks[pos++];
  const is = (t, v) => { const x = peek(); return x.t === t && (v === undefined || x.v === v); };
  const accept = (t, v) => { if (is(t, v)) { return next(); } return null; };
  const expect = (t, v) => { const x = next(); if (x.t !== t || (v !== undefined && x.v !== v)) throw new SparqlError(`'${v ?? t}'이(가) 필요한 자리에 '${x.v ?? x.t}'이(가) 있습니다`); return x; };
  const pname = x => { const ns = prefixes[x.v.prefix]; if (ns === undefined) throw new SparqlError(`정의되지 않은 접두어 '${x.v.prefix}:'`); return ns + x.v.local; };

  while (is('KW', 'PREFIX') || is('KW', 'BASE')) {
    if (accept('KW', 'PREFIX')) { const p = expect('PN'); const iri = expect('IRI').v; prefixes[p.v.prefix] = iri; }
    else { next(); expect('IRI'); }
  }
  const q = parseSelectOrAsk();
  if (!is('EOF')) throw new SparqlError(`질의 끝에 해석할 수 없는 내용이 있습니다: '${peek().v}'`);
  q.prefixes = prefixes;
  return q;

  function parseSelectOrAsk() {
    const q = { type: 'SELECT', distinct: false, projection: [], groupBy: [], having: [], orderBy: [], limit: null, offset: 0 };
    if (accept('KW', 'ASK')) { q.type = 'ASK'; accept('KW', 'WHERE'); q.where = groupPattern(); return q; }
    expect('KW', 'SELECT');
    if (accept('KW', 'DISTINCT') || accept('KW', 'REDUCED')) q.distinct = true;
    if (accept('P', '*')) q.projection = '*';
    else {
      while (is('VAR') || is('P', '(')) {
        if (is('VAR')) q.projection.push({ var: next().v });
        else { expect('P', '('); const e = expr(); expect('KW', 'AS'); const v = expect('VAR').v; expect('P', ')'); q.projection.push({ expr: e, var: v }); }
      }
      if (!q.projection.length) throw new SparqlError('SELECT 뒤에 변수가 필요합니다');
    }
    accept('KW', 'WHERE');
    q.where = groupPattern();
    if (accept('KW', 'GROUP')) {
      expect('KW', 'BY');
      while (is('VAR') || is('P', '(')) {
        if (is('VAR')) q.groupBy.push({ type: 'var', name: next().v });
        else { next(); const e = expr(); let as = null; if (accept('KW', 'AS')) as = expect('VAR').v; expect('P', ')'); q.groupBy.push(as ? { type: 'bindAs', expr: e, name: as } : e); }
      }
    }
    if (accept('KW', 'HAVING')) { while (is('P', '(')) { q.having.push(bracketted()); } }
    if (accept('KW', 'ORDER')) {
      expect('KW', 'BY');
      while (true) {
        if (accept('KW', 'ASC')) q.orderBy.push({ expr: bracketted(), desc: false });
        else if (accept('KW', 'DESC')) q.orderBy.push({ expr: bracketted(), desc: true });
        else if (is('VAR')) q.orderBy.push({ expr: { type: 'var', name: next().v }, desc: false });
        else if (is('P', '(')) q.orderBy.push({ expr: bracketted(), desc: false });
        else break;
      }
    }
    while (is('KW', 'LIMIT') || is('KW', 'OFFSET')) {
      if (accept('KW', 'LIMIT')) q.limit = Number(expect('NUM').v); else { next(); q.offset = Number(expect('NUM').v); }
    }
    return q;
  }
  function bracketted() { expect('P', '('); const e = expr(); expect('P', ')'); return e; }

  function groupPattern() {
    expect('P', '{');
    const g = { type: 'group', elements: [] };
    if (is('KW', 'SELECT')) { const sub = parseSelectOrAsk(); expect('P', '}'); return { type: 'group', elements: [{ type: 'subquery', query: sub }] }; }
    let bgp = null;
    const flush = () => { if (bgp && bgp.triples.length) g.elements.push(bgp); bgp = null; };
    while (!is('P', '}')) {
      if (accept('KW', 'FILTER')) { flush(); g.elements.push({ type: 'filter', expr: constraint() }); accept('P', '.'); continue; }
      if (accept('KW', 'OPTIONAL')) { flush(); g.elements.push({ type: 'optional', group: groupPattern() }); accept('P', '.'); continue; }
      if (accept('KW', 'MINUS')) { flush(); g.elements.push({ type: 'minus', group: groupPattern() }); accept('P', '.'); continue; }
      if (accept('KW', 'BIND')) { flush(); expect('P', '('); const e = expr(); expect('KW', 'AS'); const v = expect('VAR').v; expect('P', ')'); g.elements.push({ type: 'bind', expr: e, var: v }); accept('P', '.'); continue; }
      if (accept('KW', 'VALUES')) { flush(); g.elements.push(valuesBlock()); accept('P', '.'); continue; }
      if (is('P', '{')) {
        flush();
        const groups = [groupPattern()];
        while (accept('KW', 'UNION')) groups.push(groupPattern());
        g.elements.push(groups.length > 1 ? { type: 'union', groups } : groups[0]);
        accept('P', '.'); continue;
      }
      if (!bgp) bgp = { type: 'bgp', triples: [] };
      triplesSameSubject(bgp.triples);
      if (!accept('P', '.')) { if (!is('P', '}') && !is('KW')) { if (!is('P', '{')) throw new SparqlError(`트리플 패턴 뒤에 '.'이 필요합니다 ('${peek().v}')`); } }
    }
    flush();
    expect('P', '}');
    return g;
  }
  function valuesBlock() {
    let vars = [];
    if (is('VAR')) vars = [next().v];
    else { expect('P', '('); while (is('VAR')) vars.push(next().v); expect('P', ')'); }
    expect('P', '{'); const rows = [];
    while (!is('P', '}')) {
      if (vars.length === 1 && !is('P', '(')) { rows.push([valueTerm()]); continue; }
      expect('P', '('); const r = []; while (!is('P', ')')) r.push(valueTerm()); expect('P', ')'); rows.push(r);
    }
    expect('P', '}');
    return { type: 'values', vars, rows };
  }
  function valueTerm() { if (accept('KW', 'UNDEF')) return null; return termOnly(); }
  function termOnly() {
    const x = peek();
    if (x.t === 'IRI') { next(); return x.v; }
    if (x.t === 'PN') { next(); return pname(x); }
    if (x.t === 'A') { next(); return RDF_TYPE; }
    if (x.t === 'NUM') { next(); return numLit(x.v); }
    if (x.t === 'KW' && (x.v === 'TRUE' || x.v === 'FALSE')) { next(); return boolLit(x.v === 'TRUE'); }
    if (x.t === 'STR') {
      next();
      if (is('LANG')) return literal(x.v, '@' + next().v);
      if (accept('^^')) { const d = next(); return literal(x.v, d.t === 'IRI' ? d.v : pname(d)); }
      return literal(x.v);
    }
    throw new SparqlError(`값이 필요한 자리에 '${x.v ?? x.t}'이(가) 있습니다`);
  }
  function numLit(v) { return literal(v.replace(/^\+/, ''), NS.xsd + (/[eE]/.test(v) ? 'double' : v.includes('.') ? 'decimal' : 'integer')); }
  function varOrTerm() {
    if (is('VAR')) return { type: 'var', name: next().v };
    if (is('P', '[')) { /* 미지원 */ throw new SparqlError('질의 안의 [ ] 빈 노드는 지원하지 않습니다'); }
    return { type: 'term', value: termOnly() };
  }
  function triplesSameSubject(out) {
    const s = varOrTerm();
    while (true) {
      const p = verbPath();
      while (true) { out.push({ s, p, o: varOrTerm() }); if (accept('P', ',')) continue; break; }
      if (accept('P', ';')) { while (accept('P', ';')); if (is('P', '.') || is('P', '}')) return; continue; }
      return;
    }
  }
  // 속성 경로
  function verbPath() {
    if (is('VAR')) return { type: 'var', name: next().v };
    const p = pathAlt();
    return p.type === 'iri' ? { type: 'term', value: p.iri } : { type: 'path', path: p };
  }
  function pathAlt() { const xs = [pathSeq()]; while (accept('P', '|')) xs.push(pathSeq()); return xs.length > 1 ? { type: 'alt', items: xs } : xs[0]; }
  function pathSeq() { const xs = [pathElt()]; while (accept('P', '/')) xs.push(pathElt()); return xs.length > 1 ? { type: 'seq', items: xs } : xs[0]; }
  function pathElt() {
    let inv = false; if (accept('P', '^')) inv = true;
    let prim;
    if (accept('P', '(')) { prim = pathAlt(); expect('P', ')'); }
    else if (accept('A')) prim = { type: 'iri', iri: RDF_TYPE };
    else { const x = next(); if (x.t === 'IRI') prim = { type: 'iri', iri: x.v }; else if (x.t === 'PN') prim = { type: 'iri', iri: pname(x) }; else throw new SparqlError(`술어가 필요한 자리에 '${x.v ?? x.t}'이(가) 있습니다`); }
    let mod = null;
    if (is('P', '*') || is('P', '+') || is('P', '?')) mod = next().v;
    let r = prim; if (mod) r = { type: 'mod', mod, item: r }; if (inv) r = { type: 'inv', item: r };
    return r;
  }
  // 식
  function constraint() {
    if (is('P', '(')) return bracketted();
    if (accept('KW', 'NOT')) { expect('KW', 'EXISTS'); return { type: 'exists', negated: true, group: groupPattern() }; }
    if (accept('KW', 'EXISTS')) return { type: 'exists', negated: false, group: groupPattern() };
    return primary();
  }
  function expr() { return orExpr(); }
  function orExpr() { let l = andExpr(); while (accept('OP', '||')) l = { type: 'or', l, r: andExpr() }; return l; }
  function andExpr() { let l = relExpr(); while (accept('OP', '&&')) l = { type: 'and', l, r: relExpr() }; return l; }
  function relExpr() {
    const l = addExpr();
    if (is('OP') && ['=', '!=', '<', '>', '<=', '>='].includes(peek().v)) { const op = next().v; return { type: 'cmp', op, l, r: addExpr() }; }
    if (is('KW', 'IN') || (is('KW', 'NOT') && peek(1).t === 'KW' && peek(1).v === 'IN')) {
      const negated = !!accept('KW', 'NOT'); expect('KW', 'IN'); expect('P', '(');
      const list = []; if (!is('P', ')')) { list.push(expr()); while (accept('P', ',')) list.push(expr()); }
      expect('P', ')'); return { type: 'in', negated, l, list };
    }
    return l;
  }
  function addExpr() {
    let l = mulExpr();
    while (true) {
      if (accept('P', '+')) l = { type: 'arith', op: '+', l, r: mulExpr() };
      else if (accept('P', '-')) l = { type: 'arith', op: '-', l, r: mulExpr() };
      else if (is('NUM') && /^[+-]/.test(peek().v)) { const t = next(); l = { type: 'arith', op: '+', l, r: { type: 'term', value: numLit(t.v) } }; }
      else return l;
    }
  }
  function mulExpr() {
    let l = unary();
    while (true) {
      if (accept('P', '*')) l = { type: 'arith', op: '*', l, r: unary() };
      else if (accept('P', '/')) l = { type: 'arith', op: '/', l, r: unary() };
      else return l;
    }
  }
  function unary() {
    if (accept('OP', '!')) return { type: 'not', e: unary() };
    if (accept('P', '-')) return { type: 'neg', e: unary() };
    accept('P', '+');
    return primary();
  }
  function primary() {
    const x = peek();
    if (x.t === 'P' && x.v === '(') return bracketted();
    if (x.t === 'VAR') { next(); return { type: 'var', name: x.v }; }
    if (x.t === 'KW' && x.v === 'NOT') { next(); expect('KW', 'EXISTS'); return { type: 'exists', negated: true, group: groupPattern() }; }
    if (x.t === 'KW' && x.v === 'EXISTS') { next(); return { type: 'exists', negated: false, group: groupPattern() }; }
    if (x.t === 'KW' && AGGS.has(x.v)) {
      next(); expect('P', '('); const distinct = !!accept('KW', 'DISTINCT'); let e = null;
      if (accept('P', '*')) e = null; else e = expr();
      let sep = ' ';
      if (accept('P', ';')) { expect('KW', 'SEPARATOR'); expect('OP', '='); sep = expect('STR').v; }
      expect('P', ')'); return { type: 'agg', name: x.v, distinct, e, sep };
    }
    if (x.t === 'FN') {
      next(); expect('P', '('); const args = [];
      if (!is('P', ')')) { args.push(expr()); while (accept('P', ',')) args.push(expr()); }
      expect('P', ')'); return { type: 'call', name: x.v, args };
    }
    return { type: 'term', value: termOnly() };
  }
}

// ---------------------------------------------------------------- 실행
const XSD = NS.xsd;
const toNum = t => (isLiteral(t) && isNumericLit(t)) ? Number(litParts(t).lex) : NaN;
const numTerm = v => Number.isInteger(v) ? intLit(v) : literal(String(v), XSD + 'decimal');

function ebv(v) {
  if (v === undefined || v === null) throw new Error('unbound');
  if (typeof v === 'boolean') return v;
  if (isLiteral(v)) {
    const { lex, datatype } = litParts(v);
    if (datatype === XSD + 'boolean') return lex === 'true' || lex === '1';
    if (isNumericLit(v)) return Number(lex) !== 0 && !Number.isNaN(Number(lex));
    return lex.length > 0;
  }
  throw new Error('ebv');
}
const asTerm = v => typeof v === 'boolean' ? boolLit(v) : v;

function compareTerms(a, b) {
  // 정렬용 비교
  if (a === undefined) return b === undefined ? 0 : -1;
  if (b === undefined) return 1;
  const na = toNum(a), nb = toNum(b);
  if (!Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
  const sa = lexical(a), sb = lexical(b);
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}

export class QueryEngine {
  constructor(graph) { this.g = graph; }

  run(queryOrText, prefixes) {
    const q = typeof queryOrText === 'string' ? parseQuery(queryOrText, prefixes) : queryOrText;
    return this.execQuery(q, {});
  }

  execQuery(q, initial) {
    let sols = this.evalGroup(q.where, [initial]);
    if (q.type === 'ASK') return { type: 'ASK', boolean: sols.length > 0 };
    const hasAgg = q.groupBy.length > 0 || (q.projection !== '*' && q.projection.some(p => p.expr && containsAgg(p.expr))) || q.having.length > 0;
    let rows;
    if (hasAgg) {
      const groups = new Map();
      for (const s of sols) {
        const keyVals = q.groupBy.map(e => {
          if (e.type === 'bindAs') { const v = this.evalExprSafe(e.expr, s); s[e.name] = v; return v; }
          return this.evalExprSafe(e, s);
        });
        const k = keyVals.map(v => v ?? '\u0000').join('\u0002');
        if (!groups.has(k)) groups.set(k, { key: keyVals, rows: [] });
        groups.get(k).rows.push(s);
      }
      if (!groups.size && !q.groupBy.length) groups.set('', { key: [], rows: [] });
      rows = [];
      for (const { rows: grs } of groups.values()) {
        const base = Object.assign({}, grs[0] || {});
        const ctx = { rows: grs, base };
        let ok = true;
        for (const h of q.having) { try { if (!ebv(this.evalExpr(h, base, ctx))) { ok = false; break; } } catch { ok = false; break; } }
        if (!ok) continue;
        const out = {};
        if (q.projection === '*') Object.assign(out, base);
        else for (const p of q.projection) {
          if (p.expr) { const v = this.evalExprSafe(p.expr, base, ctx); if (v !== undefined) out[p.var] = asTerm(v); }
          else if (base[p.var] !== undefined) out[p.var] = base[p.var];
        }
        rows.push(out);
      }
    } else {
      rows = sols.map(s => {
        if (q.projection === '*') return Object.assign({}, s);
        const out = {};
        for (const p of q.projection) {
          if (p.expr) { const v = this.evalExprSafe(p.expr, s); if (v !== undefined) out[p.var] = asTerm(v); }
          else if (s[p.var] !== undefined) out[p.var] = s[p.var];
        }
        out.__sol = s;
        return out;
      });
    }
    if (q.orderBy.length) {
      rows.sort((a, b) => {
        for (const o of q.orderBy) {
          const sa = a.__sol || a, sb = b.__sol || b;
          const c = compareTerms(asTerm(this.evalExprSafe(o.expr, sa)), asTerm(this.evalExprSafe(o.expr, sb)));
          if (c) return o.desc ? -c : c;
        }
        return 0;
      });
    }
    rows.forEach(r => delete r.__sol);
    if (q.distinct) {
      const seen = new Set(); rows = rows.filter(r => { const k = JSON.stringify(Object.entries(r).sort()); if (seen.has(k)) return false; seen.add(k); return true; });
    }
    if (q.offset) rows = rows.slice(q.offset);
    if (q.limit !== null) rows = rows.slice(0, q.limit);
    const vars = q.projection === '*' ? [...new Set(rows.flatMap(r => Object.keys(r)))] : q.projection.map(p => p.var);
    return { type: 'SELECT', vars, rows };
  }

  evalGroup(group, input) {
    let sols = input;
    const filters = [];
    for (const el of group.elements) {
      if (!sols.length) break;
      switch (el.type) {
        case 'bgp': sols = this.evalBGP(el.triples, sols); break;
        case 'filter': filters.push(el.expr); break;
        case 'optional': {
          const out = [];
          for (const s of sols) { const r = this.evalGroup(el.group, [s]); if (r.length) out.push(...r); else out.push(s); }
          sols = out; break;
        }
        case 'minus': {
          sols = sols.filter(s => {
            const r = this.evalGroup(el.group, [{}]);
            return !r.some(m => { const shared = Object.keys(m).filter(k => k in s); return shared.length && shared.every(k => m[k] === s[k]); });
          });
          break;
        }
        case 'union': { const out = []; for (const s of sols) for (const g of el.groups) out.push(...this.evalGroup(g, [s])); sols = out; break; }
        case 'group': { const out = []; for (const s of sols) out.push(...this.evalGroup(el, [s])); sols = out; break; }
        case 'bind': {
          sols = sols.map(s => { const v = this.evalExprSafe(el.expr, s); const c = Object.assign({}, s); if (v !== undefined) c[el.var] = asTerm(v); return c; });
          break;
        }
        case 'values': {
          const out = [];
          for (const s of sols) for (const row of el.rows) {
            let ok = true; const c = Object.assign({}, s);
            el.vars.forEach((v, k) => { const val = row[k]; if (val === null) return; if (c[v] !== undefined && c[v] !== val) ok = false; else c[v] = val; });
            if (ok) out.push(c);
          }
          sols = out; break;
        }
        case 'subquery': {
          const res = this.execQuery(el.query, {});
          const out = [];
          for (const s of sols) for (const r of res.rows) {
            let ok = true; const c = Object.assign({}, s);
            for (const [k, v] of Object.entries(r)) { if (c[k] !== undefined && c[k] !== v) { ok = false; break; } c[k] = v; }
            if (ok) out.push(c);
          }
          sols = out; break;
        }
        default: throw new SparqlError('지원하지 않는 패턴: ' + el.type);
      }
    }
    if (filters.length) sols = sols.filter(s => filters.every(f => { try { return ebv(this.evalExpr(f, s)); } catch { return false; } }));
    return sols;
  }

  evalBGP(triples, input) {
    let sols = input;
    const remaining = triples.slice();
    const boundVars = new Set(Object.keys(input[0] || {}));
    const order = [];
    const cost = tp => {
      const b = x => x.type === 'term' || (x.type === 'var' && boundVars.has(x.name));
      let c = 0; if (!b(tp.s)) c += 4; if (tp.p.type === 'path') c += 3; else if (!b(tp.p)) c += 2; if (!b(tp.o)) c += 3;
      return c;
    };
    while (remaining.length) {
      remaining.sort((a, b) => cost(a) - cost(b));
      const tp = remaining.shift(); order.push(tp);
      for (const x of [tp.s, tp.p, tp.o]) if (x.type === 'var') boundVars.add(x.name);
    }
    for (const tp of order) {
      const out = [];
      for (const s of sols) {
        const sv = tp.s.type === 'var' ? s[tp.s.name] : tp.s.value;
        const ov = tp.o.type === 'var' ? s[tp.o.name] : tp.o.value;
        if (tp.p.type === 'path') {
          for (const [a, b] of this.evalPath(tp.p.path, sv ?? null, ov ?? null)) {
            const c = Object.assign({}, s);
            if (!bindVar(c, tp.s, a) || !bindVar(c, tp.o, b)) continue;
            out.push(c);
          }
          continue;
        }
        const pv = tp.p.type === 'var' ? s[tp.p.name] : tp.p.value;
        for (const [a, p, b] of this.g.match(sv ?? null, pv ?? null, ov ?? null)) {
          const c = Object.assign({}, s);
          if (!bindVar(c, tp.s, a) || !bindVar(c, tp.p, p) || !bindVar(c, tp.o, b)) continue;
          out.push(c);
        }
      }
      sols = out;
      if (!sols.length) break;
    }
    return sols;
  }

  // 속성 경로: (s, o) 쌍의 배열을 돌려준다
  evalPath(path, s, o) {
    const g = this.g;
    switch (path.type) {
      case 'iri': return g.match(s, path.iri, o).map(([a, , b]) => [a, b]);
      case 'inv': return this.evalPath(path.item, o, s).map(([a, b]) => [b, a]);
      case 'alt': { const seen = new Set(), out = []; for (const it of path.items) for (const pr of this.evalPath(it, s, o)) { const k = pr.join('\u0001'); if (!seen.has(k)) { seen.add(k); out.push(pr); } } return out; }
      case 'seq': {
        const [first, ...rest] = path.items;
        const restPath = rest.length === 1 ? rest[0] : { type: 'seq', items: rest };
        const out = [], seen = new Set();
        for (const [a, m] of this.evalPath(first, s, null)) for (const [, b] of this.evalPath(restPath, m, o)) { const k = a + '\u0001' + b; if (!seen.has(k)) { seen.add(k); out.push([a, b]); } }
        return out;
      }
      case 'mod': {
        const step = x => this.evalPath(path.item, x, null).map(([, b]) => b);
        const closureFrom = (start, zero) => {
          const res = new Set(zero ? [start] : []); const queue = [start]; const visited = new Set([start]);
          while (queue.length) { const x = queue.shift(); for (const y of step(x)) { res.add(y); if (!visited.has(y)) { visited.add(y); queue.push(y); } } }
          return res;
        };
        const zero = path.mod !== '+';
        if (path.mod === '?') {
          const out = []; const add = (a, b) => { if (o == null || b === o) out.push([a, b]); };
          const starts = s != null ? [s] : this.allNodes();
          for (const a of starts) { add(a, a); for (const b of step(a)) add(a, b); }
          return out;
        }
        if (s != null) return [...closureFrom(s, zero)].filter(b => o == null || b === o).map(b => [s, b]);
        if (o != null) {
          const inv = { type: 'mod', mod: path.mod, item: { type: 'inv', item: path.item } };
          return this.evalPath(inv, o, null).map(([a, b]) => [b, a]);
        }
        const out = []; for (const a of this.allNodes()) for (const b of closureFrom(a, zero)) out.push([a, b]);
        return out;
      }
    }
    throw new SparqlError('알 수 없는 경로');
  }
  allNodes() {
    if (this._nodes) return this._nodes;
    const set = new Set(); for (const [a, , b] of this.g.triples()) { set.add(a); if (!isLiteral(b)) set.add(b); }
    return (this._nodes = [...set]);
  }

  evalExprSafe(e, s, ctx) { try { return this.evalExpr(e, s, ctx); } catch { return undefined; } }

  evalExpr(e, s, ctx) {
    switch (e.type) {
      case 'term': return e.value;
      case 'var': { const v = s[e.name]; if (v === undefined) throw new Error('unbound'); return v; }
      case 'or': {
        let le = null; try { if (ebv(this.evalExpr(e.l, s, ctx))) return true; } catch (x) { le = x; }
        if (ebv(this.evalExpr(e.r, s, ctx))) return true; if (le) throw le; return false;
      }
      case 'and': return ebv(this.evalExpr(e.l, s, ctx)) && ebv(this.evalExpr(e.r, s, ctx));
      case 'not': return !ebv(this.evalExpr(e.e, s, ctx));
      case 'neg': { const v = toNum(asTerm(this.evalExpr(e.e, s, ctx))); if (Number.isNaN(v)) throw new Error('nan'); return numTerm(-v); }
      case 'cmp': return compare(e.op, asTerm(this.evalExpr(e.l, s, ctx)), asTerm(this.evalExpr(e.r, s, ctx)));
      case 'arith': {
        const a = toNum(asTerm(this.evalExpr(e.l, s, ctx))), b = toNum(asTerm(this.evalExpr(e.r, s, ctx)));
        if (Number.isNaN(a) || Number.isNaN(b)) throw new Error('nan');
        const r = e.op === '+' ? a + b : e.op === '-' ? a - b : e.op === '*' ? a * b : a / b;
        return numTerm(r);
      }
      case 'in': {
        const l = asTerm(this.evalExpr(e.l, s, ctx));
        const found = e.list.some(x => { try { return compare('=', l, asTerm(this.evalExpr(x, s, ctx))); } catch { return false; } });
        return e.negated ? !found : found;
      }
      case 'exists': { const r = this.evalGroup(e.group, [s]); return e.negated ? r.length === 0 : r.length > 0; }
      case 'agg': return this.evalAgg(e, ctx);
      case 'call': return this.evalCall(e, s, ctx);
    }
    throw new Error('expr');
  }

  evalAgg(e, ctx) {
    if (!ctx) throw new SparqlError('집계 함수는 GROUP BY 또는 집계 질의에서만 쓸 수 있습니다');
    let vals = [];
    for (const r of ctx.rows) {
      if (e.e === null) { vals.push('*' + vals.length); continue; }
      try { const v = asTerm(this.evalExpr(e.e, r)); if (v !== undefined) vals.push(v); } catch { /* 미바인딩 제외 */ }
    }
    if (e.distinct) vals = [...new Set(vals)];
    switch (e.name) {
      case 'COUNT': return intLit(vals.length);
      case 'SUM': return numTerm(vals.reduce((a, v) => a + (toNum(v) || 0), 0));
      case 'AVG': return vals.length ? numTerm(vals.reduce((a, v) => a + (toNum(v) || 0), 0) / vals.length) : intLit(0);
      case 'MIN': if (!vals.length) throw new Error('empty'); return vals.slice().sort(compareTerms)[0];
      case 'MAX': if (!vals.length) throw new Error('empty'); return vals.slice().sort(compareTerms).pop();
      case 'SAMPLE': if (!vals.length) throw new Error('empty'); return vals[0];
      case 'GROUP_CONCAT': return literal(vals.map(v => lexical(v)).join(e.sep));
    }
    throw new Error('agg');
  }

  evalCall(e, s, ctx) {
    const A = i => asTerm(this.evalExpr(e.args[i], s, ctx));
    const str = t => isLiteral(t) ? litParts(t).lex : String(t);
    switch (e.name) {
      case 'STR': return literal(str(A(0)));
      case 'LANG': return literal(isLiteral(A(0)) ? litParts(A(0)).lang : '');
      case 'DATATYPE': return litParts(A(0)).datatype;
      case 'BOUND': return e.args[0].type === 'var' && s[e.args[0].name] !== undefined;
      case 'IF': return ebv(this.evalExpr(e.args[0], s, ctx)) ? A(1) : A(2);
      case 'COALESCE': for (let i = 0; i < e.args.length; i++) { try { const v = A(i); if (v !== undefined) return v; } catch { } } throw new Error('coalesce');
      case 'ISIRI': case 'ISURI': return isIRI(A(0));
      case 'ISLITERAL': return isLiteral(A(0));
      case 'ISBLANK': return isBlank(A(0));
      case 'ISNUMERIC': return isNumericLit(A(0));
      case 'STRLEN': return intLit([...str(A(0))].length);
      case 'CONCAT': return literal(e.args.map((_, i) => str(A(i))).join(''));
      case 'STRSTARTS': return str(A(0)).startsWith(str(A(1)));
      case 'STRENDS': return str(A(0)).endsWith(str(A(1)));
      case 'CONTAINS': return str(A(0)).includes(str(A(1)));
      case 'LCASE': return literal(str(A(0)).toLowerCase());
      case 'UCASE': return literal(str(A(0)).toUpperCase());
      case 'REGEX': return new RegExp(str(A(1)), e.args[2] ? str(A(2)).replace(/[^imsu]/g, '') : '').test(str(A(0)));
      case 'ABS': return numTerm(Math.abs(toNum(A(0))));
      case 'SAMETERM': return A(0) === A(1);
    }
    throw new SparqlError(`지원하지 않는 함수 ${e.name}()`);
  }
}

function bindVar(sol, node, val) {
  if (node.type !== 'var') return true;
  const cur = sol[node.name];
  if (cur === undefined) { sol[node.name] = val; return true; }
  return cur === val;
}
function containsAgg(e) {
  if (!e || typeof e !== 'object') return false;
  if (e.type === 'agg') return true;
  return Object.values(e).some(v => Array.isArray(v) ? v.some(containsAgg) : (v && typeof v === 'object' && containsAgg(v)));
}
function compare(op, a, b) {
  if (a === undefined || b === undefined) throw new Error('unbound');
  const na = toNum(a), nb = toNum(b);
  if (!Number.isNaN(na) && !Number.isNaN(nb)) {
    switch (op) { case '=': return na === nb; case '!=': return na !== nb; case '<': return na < nb; case '>': return na > nb; case '<=': return na <= nb; case '>=': return na >= nb; }
  }
  if (op === '=') return termEq(a, b);
  if (op === '!=') return !termEq(a, b);
  if (isLiteral(a) && isLiteral(b)) {
    const sa = litParts(a).lex, sb = litParts(b).lex;
    switch (op) { case '<': return sa < sb; case '>': return sa > sb; case '<=': return sa <= sb; case '>=': return sa >= sb; }
  }
  throw new Error('incomparable');
}
function termEq(a, b) {
  if (a === b) return true;
  if (isLiteral(a) && isLiteral(b)) {
    const pa = litParts(a), pb = litParts(b);
    const bool = NS.xsd + 'boolean';
    if (pa.datatype === bool && pb.datatype === bool) return (pa.lex === 'true' || pa.lex === '1') === (pb.lex === 'true' || pb.lex === '1');
    return pa.lex === pb.lex && pa.lang === pb.lang && pa.datatype === pb.datatype;
  }
  return false;
}
