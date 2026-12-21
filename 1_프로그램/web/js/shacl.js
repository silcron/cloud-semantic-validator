// =====================================================================
// shacl.js - SHACL Core 검증기 (W3C SHACL 부분집합)
// 지원: sh:NodeShape, sh:targetClass, sh:targetNode, sh:property, sh:path(IRI 또는 ^IRI)
//       sh:minCount sh:maxCount sh:datatype sh:class sh:in sh:pattern(sh:flags) sh:minLength sh:maxLength
//       sh:minInclusive sh:maxInclusive sh:hasValue sh:nodeKind, sh:message sh:name sh:severity
// 결과는 SHACL 검증 보고서와 같은 필드(focusNode, resultPath, value, sourceConstraintComponent ...)를 가진다.
// =====================================================================
import { Graph, NS, RDF_TYPE, isLiteral, isIRI, isBlank, litParts, lexical, literal, boolLit } from './rdf.js';

const SH = NS.sh;
const SCO = NS.rdfs + 'subClassOf';

function instancesOf(g, cls) {
  // SHACL 정의: rdf:type/rdfs:subClassOf* 로 cls 에 닿는 노드
  const classes = new Set([cls]); const queue = [cls];
  while (queue.length) { const c = queue.shift(); for (const sub of g.subjects(SCO, c)) if (!classes.has(sub)) { classes.add(sub); queue.push(sub); } }
  const out = new Set(); for (const c of classes) for (const x of g.subjects(RDF_TYPE, c)) out.add(x);
  return out;
}
function isInstance(g, node, cls) {
  const seen = new Set(); const queue = g.objects(node, RDF_TYPE).slice();
  while (queue.length) { const c = queue.shift(); if (c === cls) return true; if (seen.has(c)) continue; seen.add(c); queue.push(...g.objects(c, SCO)); }
  return false;
}

export function validateShacl(data, shapes) {
  const results = [];
  const nodeShapes = new Set([...shapes.subjects(RDF_TYPE, SH + 'NodeShape')]);
  for (const shape of nodeShapes) {
    const focus = new Set();
    for (const c of shapes.objects(shape, SH + 'targetClass')) for (const x of instancesOf(data, c)) focus.add(x);
    for (const n of shapes.objects(shape, SH + 'targetNode')) focus.add(n);
    for (const ps of shapes.objects(shape, SH + 'property')) {
      const pathNode = shapes.value(ps, SH + 'path');
      let inverse = false, path = pathNode;
      if (isBlank(pathNode)) { const inv = shapes.value(pathNode, SH + 'inversePath'); if (inv) { inverse = true; path = inv; } }
      const message = lexical(shapes.value(ps, SH + 'message') || '');
      const name = lexical(shapes.value(ps, SH + 'name') || '');
      const severity = shapes.value(ps, SH + 'severity') || SH + 'Violation';
      const C = k => shapes.value(ps, SH + k);
      for (const f of focus) {
        const values = inverse ? data.subjects(path, f) : data.objects(f, path);
        const fail = (component, value, detail) => results.push({ focusNode: f, resultPath: path, value, sourceShape: ps, sourceConstraintComponent: SH + component + 'ConstraintComponent', severity, message, name, detail });
        const minC = C('minCount'); if (minC !== undefined && values.length < Number(lexical(minC))) fail('MinCount', undefined, `값 ${values.length}개 (최소 ${lexical(minC)}개)`);
        const maxC = C('maxCount'); if (maxC !== undefined && values.length > Number(lexical(maxC))) fail('MaxCount', undefined, `값 ${values.length}개 (최대 ${lexical(maxC)}개)`);
        for (const v of values) {
          const dt = C('datatype'); if (dt && !(isLiteral(v) && litParts(v).datatype === dt)) fail('Datatype', v, `데이터타입이 ${dt.split('#').pop()}가 아님`);
          const cls = C('class'); if (cls && !isInstance(data, v, cls)) fail('Class', v, `${cls.split('#').pop()} 의 개체가 아님`);
          const inL = C('in'); if (inL && !data_list(shapes, inL).includes(v)) fail('In', v, '허용된 값 목록에 없음');
          const hv = C('hasValue'); if (hv && !values.includes(hv)) fail('HasValue', undefined, '필수 값이 없음');
          const lex = isLiteral(v) ? litParts(v).lex : v;
          const pat = C('pattern'); if (pat) { const flags = lexical(C('flags') || ''); if (isBlank(v) || !new RegExp(lexical(pat), flags).test(lex)) fail('Pattern', v, `형식 ${lexical(pat)} 에 맞지 않음`); }
          const minL = C('minLength'); if (minL && [...lex].length < Number(lexical(minL))) fail('MinLength', v, `길이 ${[...lex].length} (최소 ${lexical(minL)})`);
          const maxL = C('maxLength'); if (maxL && [...lex].length > Number(lexical(maxL))) fail('MaxLength', v, `길이 ${[...lex].length} (최대 ${lexical(maxL)})`);
          const minI = C('minInclusive'); if (minI && !(Number(lex) >= Number(lexical(minI)))) fail('MinInclusive', v, `${lexical(minI)} 이상이어야 함`);
          const maxI = C('maxInclusive'); if (maxI && !(Number(lex) <= Number(lexical(maxI)))) fail('MaxInclusive', v, `${lexical(maxI)} 이하여야 함`);
          const nk = C('nodeKind');
          if (nk) { const ok = (nk === SH + 'IRI' && isIRI(v)) || (nk === SH + 'Literal' && isLiteral(v)) || (nk === SH + 'BlankNode' && isBlank(v)); if (!ok) fail('NodeKind', v, '노드 종류가 맞지 않음'); }
        }
      }
    }
  }
  return { conforms: results.length === 0, results };
}
function data_list(g, head) { return g.list(head); }

// SHACL 검증 보고서를 RDF 그래프로 (내보내기용)
export function shaclReportGraph(report) {
  const g = new Graph(); const r = '_:report'; let n = 0;
  g.add(r, RDF_TYPE, SH + 'ValidationReport');
  g.add(r, SH + 'conforms', boolLit(report.conforms));
  for (const x of report.results) {
    const b = '_:r' + (++n);
    g.add(r, SH + 'result', b); g.add(b, RDF_TYPE, SH + 'ValidationResult');
    g.add(b, SH + 'focusNode', x.focusNode); g.add(b, SH + 'resultPath', x.resultPath);
    if (x.value) g.add(b, SH + 'value', x.value);
    g.add(b, SH + 'sourceConstraintComponent', x.sourceConstraintComponent);
    g.add(b, SH + 'resultSeverity', x.severity);
    if (x.message) g.add(b, SH + 'resultMessage', literal(x.message, '@ko'));
  }
  return g;
}
