// 실행: 1_프로그램 폴더에서  node tests/run_tests.mjs   (Node 18 이상, 외부 패키지 없음)
// 1) 구성 시나리오 5종의 판정 개수와 반드시 나와야 하는 위반/정보 부족을 확인
// 2) 질문 20개(6개 유형)를 규칙 기반 해석기 + 온톨로지 검증으로 처리해 기대 판정과 비교
// 3) 출력 검증기가 일부러 틀린 LLM 답(환각)을 거부하는지 확인
// 4) 3_온톨로지_규칙 폴더의 사본이 프로그램이 실제로 읽는 web/ 파일과 같은지 확인
// 결과는 5_테스트_결과/자동_테스트_결과.md, .json 으로 저장한다 (그 폴더가 없으면 1_프로그램/test-output/).
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { kb as loadKb, scenario } from './load.mjs';
import { validate } from '../web/js/validator.js';
import { parseQuestion, answerIntent, verifyExplanation, groundIntent } from '../web/js/nl.js';

const K = loadKb();
const out = { date: new Date().toISOString(), scenarios: [], questions: [], verifier: [] };
let fail = 0;
const check = (cond, msg) => { if (!cond) { fail++; console.log('  ✗ ' + msg); } return cond; };

// ---------- 1) 시나리오
const expectations = {
  's1-normal.json': { VIOLATION: 0, INSUFFICIENT: 0, must: [] },
  's2-errors.json': { must: ['R04', 'R05', 'R07', 'R08', 'R09', 'R11', 'R15', 'R16', 'R17', 'R18', 'R21', 'R24', 'R25', 'R32', 'R34', 'R35'] },
  's3-insufficient.json': { mustInsufficient: ['R06', 'R12', 'R13', 'R16', 'R24', 'R29', 'R34', 'R35'], VIOLATIONmax: 1 },
  's4-incident.json': { must: ['R16', 'R34', 'R36'] },
  's5-peering.json': { must: ['R34'] },
};
console.log('■ 구성 시나리오');
for (const [file, ex] of Object.entries(expectations)) {
  const cfg = scenario(file); const r = validate(K, cfg);
  const vio = new Set(r.results.filter(x => x.status === 'VIOLATION').map(x => x.ruleId));
  const ins = new Set(r.results.filter(x => x.status === 'INSUFFICIENT').map(x => x.ruleId));
  let ok = r.queryLog.every(q => !q.error);
  ok = check(ok, `${file}: SPARQL 오류`) && ok;
  if ('VIOLATION' in ex) ok = check(r.counts.VIOLATION === ex.VIOLATION, `${file}: 위반 ${r.counts.VIOLATION}건 (기대 ${ex.VIOLATION})`) && ok;
  if ('INSUFFICIENT' in ex) ok = check(r.counts.INSUFFICIENT === ex.INSUFFICIENT, `${file}: 정보 부족 ${r.counts.INSUFFICIENT}건 (기대 ${ex.INSUFFICIENT})`) && ok;
  if ('VIOLATIONmax' in ex) ok = check(r.counts.VIOLATION <= ex.VIOLATIONmax, `${file}: 위반 ${r.counts.VIOLATION}건 (최대 ${ex.VIOLATIONmax})`) && ok;
  for (const m of ex.must || []) ok = check(vio.has(m), `${file}: ${m} 위반이 나와야 함`) && ok;
  for (const m of ex.mustInsufficient || []) ok = check(ins.has(m), `${file}: ${m} 정보 부족이 나와야 함`) && ok;
  const row = { file, name: cfg.meta.name, counts: r.counts, violatedRules: [...vio].sort(), insufficientRules: [...ins].sort(), stats: r.stats, ok };
  out.scenarios.push(row);
  console.log(`  ${ok ? '✓' : '✗'} ${cfg.meta.name}: 정상 ${r.counts.PASS} · 위반 ${r.counts.VIOLATION} · 정보 부족 ${r.counts.INSUFFICIENT} · 해당 없음 ${r.counts.NOT_APPLICABLE} · 권고 ${r.counts.advisories}  (트리플 ${r.stats.asserted}+추론 ${r.stats.inferred}, ${r.stats.ms.total}ms)`);
}

// ---------- 2) 질문
console.log('■ 질문 20개 (규칙 기반 해석기 + 온톨로지 검증)');
const qs = JSON.parse(readFileSync(new URL('../web/tests/questions.json', import.meta.url), 'utf8'));
const cache = new Map();
for (const q of qs) {
  const cfg = scenario(q.scenario);
  if (!cache.has(q.scenario)) cache.set(q.scenario, validate(K, cfg));
  const intent = groundIntent(parseQuestion(q.question, cfg), cfg, K);
  const ans = answerIntent(intent, cfg, K, cache.get(q.scenario));
  const rules = new Set(ans.facts.map(f => f.ruleId));
  const verdictOk = ans.verdict === q.expect;
  const ruleOk = !q.expectRule || rules.has(q.expectRule);
  const ok = verdictOk && ruleOk;
  if (!ok) fail++;
  out.questions.push({ id: q.id, category: q.category, scenario: q.scenario, question: q.question, intent: intent.intent, expect: q.expect, got: ans.verdict, expectRule: q.expectRule || '', rulesFound: [...rules], headline: ans.headline, ok });
  console.log(`  ${ok ? '✓' : '✗'} ${q.id} [${q.category}] ${q.question}\n      → 의도 ${intent.intent}, 판정 ${ans.verdict} (기대 ${q.expect}${q.expectRule ? ', ' + q.expectRule : ''}) ${ans.headline}`);
}

// ---------- 3) 출력 검증기: 일부러 만든 환각 답을 거부하는지
console.log('■ 출력 검증기 (일부러 틀리게 만든 LLM 답)');
const cfgE = scenario('s2-errors.json'); const repE = validate(K, cfgE);
const ansE = answerIntent(groundIntent(parseQuestion('app-01 서버가 인터넷에 안 나가는 이유가 뭐야?', cfgE), cfgE, K), cfgE, K, repE);
const r16 = ansE.facts.find(f => f.ruleId === 'R16');
const cases = [
  { name: '정상 답 (판정·근거 일치)', llm: { verdict: 'VIOLATION', answer: 'app-01은 사설 NAT Gateway로 경로가 잡혀 있어 인터넷으로 나갈 수 없습니다.', claims: [{ resource: 'app-01', rule: 'R16', status: 'VIOLATION' }] }, expectOk: true },
  { name: '판정을 뒤집은 답', llm: { verdict: 'PASS', answer: 'app-01은 인터넷 통신이 가능합니다.', claims: [] }, expectOk: false },
  { name: '근거와 다른 상태를 주장', llm: { verdict: 'VIOLATION', answer: '경로는 정상입니다.', claims: [{ resource: 'app-01', rule: 'R16', status: 'PASS' }] }, expectOk: false },
  { name: '없는 자원을 지어냄', llm: { verdict: 'VIOLATION', answer: 'nat-gw-03을 거치도록 바꾸면 됩니다.', claims: [] }, expectOk: false },
  { name: '추측 표현 사용', llm: { verdict: 'VIOLATION', answer: '아마 NAT 설정 문제일 수도 있습니다.', claims: [] }, expectOk: false },
  { name: '다른 클라우드 용어 혼용', llm: { verdict: 'VIOLATION', answer: 'AWS처럼 Elastic IP를 붙이면 됩니다.', claims: [] }, expectOk: false },
];
for (const c of cases) {
  const v = verifyExplanation(c.llm, ansE, cfgE);
  const ok = v.ok === c.expectOk; if (!ok) fail++;
  out.verifier.push({ case: c.name, accepted: v.ok, expectedAccepted: c.expectOk, problems: v.problems, ok });
  console.log(`  ${ok ? '✓' : '✗'} ${c.name}: ${v.ok ? '수용' : '거부'} ${v.problems.length ? '(' + v.problems.join('; ') + ')' : ''}`);
}
check(!!r16, 'R16 근거가 있어야 함');

// ---------- 3_온톨로지_규칙 사본 확인 (저장소 폴더 구조에서만)
const COPY = new URL('../../3_온톨로지_규칙/', import.meta.url);
if (existsSync(COPY)) {
  const pairs = [['ncp-vpc.ttl', 'ontology/ncp-vpc.ttl'], ['ncp-shapes.ttl', 'ontology/ncp-shapes.ttl'], ['ncp-rules.rq', 'rules/ncp-rules.rq']];
  const same = pairs.every(([a, b]) => check(readFileSync(new URL(a, COPY), 'utf8') === readFileSync(new URL('../web/' + b, import.meta.url), 'utf8'), `3_온톨로지_규칙/${a} 사본이 web/${b} 와 다름`));
  out.copies = same ? 'same' : 'different';
  console.log(same ? '3_온톨로지_규칙 사본: 프로그램이 읽는 파일과 같음' : '3_온톨로지_규칙 사본: 다름');
}

// ---------- 저장
const qOk = out.questions.filter(x => x.ok).length;
const sOk = out.scenarios.filter(x => x.ok).length;
const vOk = out.verifier.filter(x => x.ok).length;
const OUT = existsSync(new URL('../../5_테스트_결과/', import.meta.url)) ? new URL('../../5_테스트_결과/', import.meta.url) : new URL('../test-output/', import.meta.url);
mkdirSync(OUT, { recursive: true });
writeFileSync(new URL('자동_테스트_결과.json', OUT), JSON.stringify(out, null, 2));
const md = [`# 자동 테스트 결과 (생성: 1_프로그램/tests/run_tests.mjs)`, '', `실행 시각: ${out.date}`, '',
  `- 구성 시나리오: ${sOk}/${out.scenarios.length} 통과`, `- 질문(규칙 기반 해석기 경로): ${qOk}/${out.questions.length} 기대 판정 일치`, `- 출력 검증기: ${vOk}/${out.verifier.length} 기대대로 수용/거부`, '',
  '> LLM(Claude)을 쓰는 경로와 일반 LLM 비교는 웹 서비스의 [시나리오 테스트] 탭에서 실행한다. 이 파일의 결과는 LLM 없이 실행한 결과다.', '',
  '## 1. 구성 시나리오', '', '| 시나리오 | 정상 | 규칙 위반 | 정보 부족 | 해당 없음 | 권고 | 위반 규칙 | 정보 부족 규칙 |', '|---|---|---|---|---|---|---|---|',
  ...out.scenarios.map(s => `| ${s.name} | ${s.counts.PASS} | ${s.counts.VIOLATION} | ${s.counts.INSUFFICIENT} | ${s.counts.NOT_APPLICABLE} | ${s.counts.advisories} | ${s.violatedRules.join(' ')} | ${s.insufficientRules.join(' ')} |`),
  '', '## 2. 질문 (6개 유형 20문항)', '', '| ID | 유형 | 질문 | 해석된 의도 | 기대 | 결과 | 일치 |', '|---|---|---|---|---|---|---|',
  ...out.questions.map(q => `| ${q.id} | ${q.category} | ${q.question} | ${q.intent} | ${q.expect}${q.expectRule ? ' (' + q.expectRule + ')' : ''} | ${q.got} | ${q.ok ? '✓' : '✗'} |`),
  '', '## 3. 출력 검증기', '', '| 사례 | 기대 | 결과 | 사유 |', '|---|---|---|---|',
  ...out.verifier.map(v => `| ${v.case} | ${v.expectedAccepted ? '수용' : '거부'} | ${v.accepted ? '수용' : '거부'} | ${v.problems.join('; ')} |`), ''].join('\n');
writeFileSync(new URL('자동_테스트_결과.md', OUT), md);
console.log(`\n요약: 시나리오 ${sOk}/${out.scenarios.length}, 질문 ${qOk}/${out.questions.length}, 검증기 ${vOk}/${out.verifier.length}, 실패 ${fail}`);
process.exit(fail ? 1 : 0);
