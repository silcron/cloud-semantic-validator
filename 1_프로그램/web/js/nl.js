// =====================================================================
// nl.js - 자연어 질의응답 계층
//   System 1 (LLM 또는 규칙 기반 해석기): 질문 → 구조화된 의도(intent)
//   온톨로지 기반 교정: 의도 안의 자원·규칙·변경 항목을 구성안/온톨로지에 맞춰 검증하고 고친다
//   System 2 (온톨로지 + SPARQL + 규칙): 판정 → 근거(facts)
//   LLM 설명 → 출력 검증(판정·주장·자원 이름·단정 표현) → 통과하면 표시, 아니면 거부하고 템플릿 답변
// 핵심 판단은 언제나 System 2 가 한다. LLM은 질문 해석과 문장 다듬기만 맡는다.
// =====================================================================
import { validate, STATUS } from './validator.js';
import { KINDS } from './model.js';

export const VERDICT = {
  PASS: '정상', VIOLATION: '규칙 위반', INSUFFICIENT: '정보 부족', NOT_APPLICABLE: '해당 없음',
  NOT_FOUND: '구성안에 없음', CLARIFY: '질문 확인 필요', OUT_OF_SCOPE: '서비스 범위 밖', EXPLAIN: '규칙 설명',
};
const RANK = { VIOLATION: 3, INSUFFICIENT: 2, PASS: 1, NOT_APPLICABLE: 0 };

export const TOPICS = [
  { key: 'internet', re: /인터넷|외부\s*(통신|접속|망|로)?|아웃바운드\s*통신|패키지|업데이트|다운로드|yum|apt|외부 api/i, rules: ['R16', 'R18', 'R24', 'R32', 'R34'] },
  { key: 'publicip', re: /공인\s*ip|public\s*ip|퍼블릭\s*ip/i, rules: ['R09', 'R17', 'R18', 'R19'] },
  { key: 'nat', re: /nat/i, rules: ['R07', 'R08', 'R09', 'R10', 'R14', 'R16', 'R24'] },
  { key: 'route', re: /route|라우트|라우팅|경로/i, rules: ['R11', 'R12', 'R13', 'R14', 'R15'] },
  { key: 'overlap', re: /겹치|겹쳐|겹침|중복/i, rules: ['R05', 'R22'] },
  { key: 'cidr', re: /cidr|대역|넷마스크|netmask|범위/i, rules: ['R01', 'R03', 'R04', 'R05'] },
  { key: 'ip', re: /사설\s*ip|private\s*ip|예약\s*ip|ip\s*(주소|개수|부족)/i, rules: ['R21', 'R22', 'R23'] },
  { key: 'acg', re: /acg|방화벽|보안\s*그룹|인바운드|inbound|아웃바운드|outbound/i, rules: ['R30', 'R31', 'R32', 'R33', 'R35'] },
  { key: 'nacl', re: /network\s*acl|nacl|네트워크\s*acl/i, rules: ['R31', 'R33', 'R36'] },
  { key: 'lb', re: /로드\s*밸런서|load\s*balancer|\blb\b|alb|nlb|target\s*group|타겟\s*그룹/i, rules: ['R25', 'R26', 'R27', 'R35'] },
  { key: 'db', re: /\bdb\b|mysql|데이터베이스|멀티\s*존|multi\s*zone|standby|스탠바이|도메인/i, rules: ['R28', 'R29', 'R35'] },
  { key: 'peering', re: /peering|피어링/i, rules: ['R34', 'R37'] },
  { key: 'vpc', re: /vpc\s*(개수|한도|몇)/i, rules: ['R02'] },
  { key: 'name', re: /이름|네이밍/i, rules: ['R06'] },
];
const DOMAIN_RE = /vpc|subnet|서브넷|nat|route|라우트|라우팅|acg|acl|공인|사설|cidr|대역|로드\s*밸런서|load\s*balancer|\blb\b|\bdb\b|mysql|peering|피어링|서버|server|인터넷|포트|port|접속|통신|방화벽|게이트웨이|gateway|\bip\b|구성|ncp|네이버\s*클라우드/i;
const OTHER_CLOUD_RE = /\baws\b|amazon|아마존|\bec2\b|azure|애저|\bgcp\b|google\s*cloud|구글\s*클라우드|nhn|toast|security\s*group|보안\s*그룹|elastic\s*ip|탄력적\s*ip|오라클\s*클라우드|oci/i;
const REALTIME_RE = /cpu|메모리\s*(사용|점유)|디스크\s*(사용|용량)|사용률|사용량|가동\s*(중|상태)|살아\s*있|지금\s*(상태|켜|떠)|ping|응답\s*시간|레이턴시|latency|트래픽\s*(량|양)|로그 보여/i;
const DEICTIC_RE = /(^|\s)(이거|그거|저거|이것|그것|저것|여기|거기)(\s|$|[은는이가요도])/;
const WHATIF_RE = /(하면|붙이면|할당하면|달면|옮기면|이동하면|바꾸면|변경하면|만들면|두면|추가하면|연결하면|빼면|삭제하면|지우면|(해|옮겨|바꿔|만들어|붙여|둬|두어|넣어|달아|연결해|추가해|할당해|이동해|변경해)도\s*(돼|되|될|괜찮))/;
const FLOW_RE = /(접속|통신|연결|ssh|rdp|ping|호출|요청|안\s*돼|안돼|안\s*되|막혀|막힘|timeout|타임아웃|느려|지연)/i;
const ASK_STATUS_RE = /(있어|있나|있습니까|있을까|확인|문제|괜찮|검사|점검|체크|맞아|맞나|맞습니까|되나|돼\?|되요|돼요|가능|만족|판단|이유|원인|왜)/;
const PORTS = [[/\bssh\b/i, 22], [/\brdp\b|원격\s*데스크톱/i, 3389], [/\bhttps\b/i, 443], [/\bhttp\b/i, 80], [/mysql|3306/i, 3306]];
const KNOWN_HYPHEN_TERMS = new Set(['ncloud-load-balancer', 'multi-zone', 'x-forwarded-for', 'e-mail', 'top-down', 'bottom-up', 'neuro-symbolic', 'in-bound', 'out-bound']);

export function vocabulary(config) {
  const items = [];
  for (const k of Object.keys(KINDS)) for (const r of (config[k] || [])) {
    if (!r || !r.id) continue;
    items.push({ id: String(r.id), name: String(r.name || r.id), kind: k, kindLabel: KINDS[k].label });
  }
  return items;
}

// ---------------------------------------------------------------- 규칙 기반 해석기 (API 키 없이 동작)
export function parseQuestion(text, config) {
  const q = String(text || '').trim();
  const low = q.toLowerCase();
  const vocab = vocabulary(config);
  const intent = { source: 'rule', question: q, intent: 'status', resources: [], unknown: [], topics: [], rules: [], change: null, flow: null, scope: null };
  if (!q) return { ...intent, intent: 'clarify' };

  // 자원 언급 찾기 (긴 이름 먼저)
  const cands = [];
  for (const v of vocab) for (const n of new Set([v.id, v.name])) if (n.length >= 2) cands.push({ n: n.toLowerCase(), v });
  cands.sort((a, b) => b.n.length - a.n.length);
  let rest = low; const found = [];
  for (const c of cands) {
    const idx = rest.indexOf(c.n);
    if (idx >= 0 && !/[a-z0-9]/.test(rest[idx + c.n.length] || '') && !/[a-z0-9-]/.test(rest[idx - 1] || '')) {
      if (!found.some(f => f.v.id === c.v.id)) found.push({ v: c.v, pos: idx });
      rest = rest.slice(0, idx) + ' '.repeat(c.n.length) + rest.slice(idx + c.n.length);
    }
  }
  found.sort((a, b) => a.pos - b.pos);
  intent.resources = found.map(f => f.v.id);
  // 구성안에 없는 자원 이름처럼 보이는 낱말 (예: web-03, redis-01)
  for (const m of rest.matchAll(/[a-z][a-z0-9]*(?:-[a-z0-9]+)+/g)) {
    const w = m[0]; if (KNOWN_HYPHEN_TERMS.has(w) || /^(kr-\d|ip-|tcp-|udp-)/.test(w)) continue;
    if (/^\d/.test(w)) continue;
    intent.unknown.push(w);
  }
  // 자원 이름과 모르는 이름을 지운 나머지 문장 (종류 힌트·포트 찾기에 사용)
  let bare = rest; for (const w of intent.unknown) bare = bare.split(w).join(' ');

  // 범위 밖
  if (OTHER_CLOUD_RE.test(q)) return { ...intent, intent: 'out_of_scope', scope: 'other_cloud' };
  if (REALTIME_RE.test(q)) return { ...intent, intent: 'out_of_scope', scope: 'realtime' };
  if (!found.length && !intent.unknown.length && !DOMAIN_RE.test(q)) return { ...intent, intent: 'out_of_scope', scope: 'general' };

  // 주제
  for (const t of TOPICS) if (t.re.test(q)) { intent.topics.push(t.key); for (const r of t.rules) if (!intent.rules.includes(r)) intent.rules.push(r); }

  // 종류 이름만 말한 경우 (예: "DB 멀티존 괜찮아?") 그 종류 자원이 하나뿐이면 그것으로 본다
  if (!found.length) {
    const kindHints = [[/\bdb\b|mysql|데이터베이스/i, 'cloudDbs'], [/로드\s*밸런서|load\s*balancer|\blb\b/i, 'loadBalancers'], [/nat\s*gateway|nat\s*게이트웨이|nat/i, 'natGateways'], [/peering|피어링/i, 'vpcPeerings']];
    for (const [re, k] of kindHints) if (re.test(bare) && (config[k] || []).length === 1) intent.resources.push(String(config[k][0].id));
  }

  if (!intent.resources.length && intent.unknown.length) return { ...intent, intent: 'not_found' };
  if (!intent.resources.length && DEICTIC_RE.test(q)) return { ...intent, intent: 'clarify' };

  const kindOf = id => vocab.find(v => v.id === id)?.kind;
  // 가정 질문 (what-if)
  if (WHATIF_RE.test(q) && intent.resources.length) {
    const res = intent.resources;
    const server = res.find(id => kindOf(id) === 'servers');
    const subnet = res.find(id => kindOf(id) === 'subnets');
    const movable = res.find(id => ['natGateways', 'servers', 'loadBalancers', 'cloudDbs'].includes(kindOf(id)));
    if (/공인\s*ip|public\s*ip|퍼블릭\s*ip/i.test(q) && /(붙이|할당|달|연결)/.test(q) && server) intent.change = { op: 'assignPublicIp', target: server };
    else if (/(공인\s*ip|public\s*ip).*(빼|해제|삭제|지우)/i.test(q) && server) intent.change = { op: 'releasePublicIp', target: server };
    else if (subnet && movable && /(옮기|옮겨|이동|만들|두|둬|넣)/.test(bare)) intent.change = { op: 'set', kind: kindOf(movable), target: movable, field: 'subnet', value: subnet };
    else if (subnet && /(public|퍼블릭|공인)\s*(subnet|서브넷)?\s*(으로|로)/i.test(bare)) intent.change = { op: 'set', kind: 'subnets', target: subnet, field: 'type', value: 'PUBLIC' };
    else if (subnet && /(private|프라이빗|사설)\s*(subnet|서브넷)?\s*(으로|로)/i.test(bare)) intent.change = { op: 'set', kind: 'subnets', target: subnet, field: 'type', value: 'PRIVATE' };
    if (intent.change) return { ...intent, intent: 'whatif' };
  }
  // 통신 진단 (두 끝점)
  const endpoints = intent.resources.filter(id => ['servers', 'cloudDbs', 'loadBalancers'].includes(kindOf(id)));
  const internetEnd = /인터넷|외부/.test(q);
  if (FLOW_RE.test(q) && (endpoints.length >= 2 || (endpoints.length === 1 && internetEnd))) {
    let port = null;
    const noIp = bare.replace(/\d+\.\d+\.\d+\.\d+(\/\d+)?/g, ' ');
    const pm = /(?<![\w.\-])(\d{1,5})(?![\w.\-])\s*(번|포트|port)?/i.exec(noIp);
    for (const [re, p] of PORTS) if (re.test(noIp)) { port = p; break; }
    if (pm && Number(pm[1]) >= 1 && Number(pm[1]) <= 65535) port = Number(pm[1]);
    if (endpoints.length === 1) {
      const e = endpoints[0];
      const fromInternet = /인터넷에서|외부에서/.test(q);
      intent.flow = fromInternet ? { from: 'internet', to: e } : { from: e, to: 'internet' };
    } else {
      // "A에서 B로" : '에서'가 붙은 쪽이 출발지
      const fromId = endpoints.find(id => new RegExp(escapeRe(nameOf(vocab, id)) + '\\s*(에서|이|가|→)').test(low) || new RegExp(escapeRe(id) + '\\s*(에서|이|가|→)').test(low)) || endpoints[0];
      intent.flow = { from: fromId, to: endpoints.find(id => id !== fromId) };
    }
    intent.flow.protocol = /\budp\b/i.test(q) ? 'UDP' : /ping|icmp/i.test(q) ? 'ICMP' : 'TCP';
    intent.flow.port = intent.flow.protocol === 'ICMP' ? null : port;
    if (intent.flow.protocol !== 'ICMP' && !port) {
      if (intent.flow.to === 'internet') intent.flow.port = 443, intent.flow.assumed = 'HTTPS(443) 기준으로 판단';
      else return { ...intent, intent: 'clarify', clarifyReason: '포트(예: 22, 3306)를 알려 주세요' };
    }
    return { ...intent, intent: 'flow' };
  }
  if (intent.resources.length) return { ...intent, intent: 'status' };
  if (intent.rules.length && ASK_STATUS_RE.test(q)) return { ...intent, intent: 'status', configWide: true };
  if (intent.rules.length) return { ...intent, intent: 'explain' };
  return { ...intent, intent: 'clarify' };
}
const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const nameOf = (vocab, id) => (vocab.find(v => v.id === id)?.name || id).toLowerCase();

// ---------------------------------------------------------------- 온톨로지 기반 교정 (LLM 해석 결과 검증)
const VALID_FIELDS = { subnets: ['type', 'usage', 'cidr', 'zone', 'vpc', 'networkAcl'], natGateways: ['subnet', 'type'], servers: ['subnet', 'privateIp', 'requiresInternet'], loadBalancers: ['subnet', 'network'], cloudDbs: ['subnet', 'standbySubnet', 'multiZone', 'publicDomain'], vpcs: ['cidr'] };
const ENUM_VALUES = { type: ['PUBLIC', 'PRIVATE'], network: ['PUBLIC', 'PRIVATE'], usage: ['GEN', 'NATGW', 'LB', 'BM'], zone: ['KR-1', 'KR-2'] };
export function groundIntent(raw, config, kb) {
  const vocab = vocabulary(config);
  const fixes = [];
  const out = { source: raw.source || 'llm', question: raw.question, intent: raw.intent, resources: [], unknown: [...(raw.unknown || [])], topics: raw.topics || [], rules: [], change: null, flow: null, scope: raw.scope || null };
  const allowedIntents = ['status', 'whatif', 'flow', 'explain', 'not_found', 'clarify', 'out_of_scope'];
  if (!allowedIntents.includes(out.intent)) { fixes.push(`알 수 없는 의도 '${raw.intent}' → status`); out.intent = 'status'; }
  const resolve = x => { if (!x) return null; const s = String(x).toLowerCase(); const v = vocab.find(v => v.id.toLowerCase() === s || v.name.toLowerCase() === s); return v ? v.id : null; };
  for (const r of raw.resources || []) { const id = resolve(r); if (id) { if (!out.resources.includes(id)) out.resources.push(id); } else { out.unknown.push(String(r)); fixes.push(`구성안에 없는 자원 '${r}' 제거`); } }
  for (const r of raw.rules || []) { if (kb.meta.has(r)) out.rules.push(r); else fixes.push(`없는 규칙 '${r}' 제거`); }
  for (const t of out.topics) { const T = TOPICS.find(x => x.key === t); if (T) for (const r of T.rules) if (!out.rules.includes(r)) out.rules.push(r); }
  if (raw.change && out.intent === 'whatif') {
    const c = raw.change; const target = resolve(c.target); const kind = vocab.find(v => v.id === target)?.kind;
    if (c.op === 'assignPublicIp' || c.op === 'releasePublicIp') { if (target && kind === 'servers') out.change = { op: c.op, target }; else fixes.push('공인 IP 변경 대상이 서버가 아님'); }
    else if (c.op === 'set' && target) {
      if (!(VALID_FIELDS[kind] || []).includes(c.field)) fixes.push(`${kind}에는 '${c.field}' 항목이 없음`);
      else {
        let value = c.value;
        if (['subnet', 'standbySubnet'].includes(c.field)) { value = resolve(value); if (!value || vocab.find(v => v.id === value)?.kind !== 'subnets') { fixes.push(`'${c.value}'는 구성안의 Subnet이 아님`); value = null; } }
        if (ENUM_VALUES[c.field]) { value = String(value || '').toUpperCase(); if (!ENUM_VALUES[c.field].includes(value)) { fixes.push(`'${c.value}'는 ${c.field} 허용값(${ENUM_VALUES[c.field].join('/')})이 아님`); value = null; } }
        if (value !== null && value !== undefined) out.change = { op: 'set', kind, target, field: c.field, value };
      }
    }
    if (!out.change) { fixes.push('검증할 수 있는 변경이 없어 상태 조회로 바꿈'); out.intent = out.resources.length ? 'status' : 'clarify'; }
  }
  if (raw.flow && out.intent === 'flow') {
    const f = raw.flow; const ep = x => (/^(internet|인터넷)$/i.test(String(x)) ? 'internet' : resolve(x));
    const from = ep(f.from), to = ep(f.to);
    const proto = ['TCP', 'UDP', 'ICMP'].includes(String(f.protocol || 'TCP').toUpperCase()) ? String(f.protocol || 'TCP').toUpperCase() : 'TCP';
    const port = proto === 'ICMP' ? null : Number(f.port) || null;
    if (!from || !to) { fixes.push('통신 끝점이 구성안에 없음'); out.intent = (from || to) ? 'not_found' : 'clarify'; if (!from && f.from) out.unknown.push(String(f.from)); if (!to && f.to) out.unknown.push(String(f.to)); }
    else if (proto !== 'ICMP' && !port) { fixes.push('포트가 없음'); out.intent = 'clarify'; out.clarifyReason = '포트(예: 22, 3306)를 알려 주세요'; }
    else out.flow = { from, to, protocol: proto, port };
  }
  if (out.intent === 'status' && !out.resources.length) {
    if (out.unknown.length) out.intent = 'not_found';
    else if (out.rules.length) out.configWide = true;
    else out.intent = 'clarify';
  }
  out.fixes = fixes;
  return out;
}

// ---------------------------------------------------------------- System 2: 판정과 근거 만들기
function relatedFocus(report, ids) {
  const iris = new Set(ids.map(id => report.lifted.index.get(id)?.iri).filter(Boolean));
  const out = new Set(iris);
  // 자원과 관련된 통신 요구사항도 함께 본다
  for (const r of report.results) if (r.focusKind === 'flows') {
    const g = report.inferred;
    const from = g.value(r.focus, 'http://csv.example.org/ncp#flowFrom'), to = g.value(r.focus, 'http://csv.example.org/ncp#flowTo');
    if (iris.has(from) || iris.has(to)) out.add(r.focus);
  }
  return out;
}
function summarize(results) {
  const real = results.filter(r => r.status !== 'NOT_APPLICABLE');
  if (!real.length) return results.length ? 'NOT_APPLICABLE' : 'NOT_APPLICABLE';
  return real.reduce((w, r) => RANK[r.status] > RANK[w] ? r.status : w, 'PASS');
}
const factOf = r => ({ resource: r.focusName, ruleId: r.ruleId, rule: r.ruleLabel, status: r.status, statusKo: r.statusKo, message: r.messages.join(' / '), fix: r.fix, docUrl: r.docUrl });

export function applyChange(config, change) {
  const c = JSON.parse(JSON.stringify(config));
  if (change.op === 'assignPublicIp') { c.publicIps = c.publicIps || []; c.publicIps.push({ id: 'pip-whatif', name: 'pip-whatif', address: '', assignedTo: change.target }); }
  else if (change.op === 'releasePublicIp') { for (const p of c.publicIps || []) if (p.assignedTo === change.target) p.assignedTo = ''; }
  else if (change.op === 'set') { const r = (c[change.kind] || []).find(x => String(x.id) === change.target); if (r) r[change.field] = change.value; }
  else if (change.op === 'addFlow') { c.flows = c.flows || []; c.flows.push(change.flow); }
  return c;
}
export function describeChange(change, config) {
  const vocab = vocabulary(config); const nm = id => vocab.find(v => v.id === id)?.name || id;
  if (change.op === 'assignPublicIp') return `${nm(change.target)}에 공인 IP를 할당`;
  if (change.op === 'releasePublicIp') return `${nm(change.target)}의 공인 IP를 해제`;
  if (change.op === 'set') return `${nm(change.target)}의 ${change.field}을(를) ${['subnet', 'standbySubnet'].includes(change.field) ? nm(change.value) : change.value}(으)로 변경`;
  return '';
}

export function answerIntent(intent, config, kb, baseReport) {
  const report = baseReport || validate(kb, config);
  const vocab = vocabulary(config); const nm = id => vocab.find(v => v.id === id)?.name || id;
  const res = { intent, verdict: null, headline: '', lines: [], facts: [], report };
  switch (intent.intent) {
    case 'out_of_scope': {
      res.verdict = 'OUT_OF_SCOPE';
      res.headline = intent.scope === 'other_cloud' ? '이 서비스는 네이버클라우드(NCP) VPC 구성 규칙만 다룹니다. 다른 클라우드(AWS·NHN Cloud 등)의 규칙은 섞지 않습니다.'
        : intent.scope === 'realtime' ? '이 서비스는 입력한 구성안의 설계 규칙을 검토합니다. 서버의 실시간 상태(CPU, 응답 시간, 가동 여부)는 알 수 없으니 NCP 콘솔의 모니터링을 확인하세요.'
          : 'NCP VPC 네트워크 구성과 관련 없는 질문이라 답하지 않습니다.';
      return res;
    }
    case 'not_found': {
      res.verdict = 'NOT_FOUND';
      res.headline = `구성안에 '${intent.unknown.join("', '")}'(이)라는 자원이 없습니다. 정보가 없다는 뜻이며, 규칙 위반으로 판단한 것은 아닙니다.`;
      res.lines.push('구성안에 있는 자원: ' + vocab.filter(v => ['servers', 'cloudDbs', 'loadBalancers', 'natGateways', 'subnets', 'vpcs'].includes(v.kind)).map(v => v.name).join(', '));
      return res;
    }
    case 'clarify': {
      res.verdict = 'CLARIFY';
      res.headline = intent.clarifyReason ? `판단하려면 정보가 더 필요합니다: ${intent.clarifyReason}.` : '어떤 자원에 대한 질문인지 알 수 없습니다. 자원 이름(예: web-01, svc-mysql)을 넣어 다시 질문해 주세요.';
      return res;
    }
    case 'explain': {
      res.verdict = 'EXPLAIN';
      res.headline = '관련 NCP 규칙입니다. (구성안의 특정 자원을 지정하면 판정까지 해 드립니다)';
      for (const id of intent.rules) { const m = kb.meta.get(id); if (m) res.lines.push(`${m.label}: ${m.text} [근거: ${m.docUrl}]`); }
      return res;
    }
    case 'whatif': {
      const after = validate(kb, applyChange(config, intent.change));
      const focus = relatedFocus(after, [intent.change.target, intent.change.value].filter(v => typeof v === 'string' && after.lifted.index.has(v)));
      const pick = rep => rep.results.filter(r => focus.has(r.focus) && (!intent.rules.length || intent.rules.includes(r.ruleId) || r.status === 'VIOLATION'));
      const beforeKeys = new Set(report.results.filter(r => r.status === 'VIOLATION').map(r => r.ruleId + r.focus + r.messages.join()));
      const newly = pick(after).filter(r => r.status === 'VIOLATION' && !beforeKeys.has(r.ruleId + r.focus + r.messages.join()));
      const desc = describeChange(intent.change, config);
      res.after = after; res.changeText = desc;
      if (newly.length) { res.verdict = 'VIOLATION'; res.headline = `아니요. ${desc}하면 규칙 위반입니다.`; res.facts = newly.map(factOf); }
      else {
        const insuff = pick(after).filter(r => r.status === 'INSUFFICIENT');
        if (insuff.length) { res.verdict = 'INSUFFICIENT'; res.headline = `${desc}했을 때 판단하려면 정보가 더 필요합니다.`; res.facts = insuff.map(factOf); }
        else { res.verdict = 'PASS'; res.headline = `${desc}해도 새로 생기는 규칙 위반은 없습니다.`; res.facts = pick(after).filter(r => r.status === 'PASS').map(factOf); }
      }
      return res;
    }
    case 'flow': {
      const f = intent.flow;
      const flowId = 'flow-question';
      const after = validate(kb, applyChange(config, { op: 'addFlow', flow: { id: flowId, name: '질문한 통신', from: f.from, to: f.to, protocol: f.protocol, port: f.port } }));
      const iri = after.lifted.index.get(flowId)?.iri;
      const rs = after.results.filter(r => r.focus === iri && r.ruleId !== 'R06');
      const label = `${f.from === 'internet' ? '인터넷' : nm(f.from)} → ${f.to === 'internet' ? '인터넷' : nm(f.to)} ${f.protocol}${f.port ? ' ' + f.port : ''}`;
      res.after = after; res.flowIri = iri; res.flowLabel = label;
      res.verdict = summarize(rs);
      res.facts = rs.filter(r => r.status !== 'NOT_APPLICABLE').map(factOf);
      res.headline = res.verdict === 'VIOLATION' ? `${label} 통신은 구성상 막혀 있습니다.` : res.verdict === 'INSUFFICIENT' ? `${label} 통신을 판단하려면 정보가 더 필요합니다.` : `${label} 통신은 구성상 허용됩니다 (경로·ACG·Network ACL 모두 통과).`;
      if (f.assumed) res.lines.push(`가정: ${f.assumed}`);
      if (res.verdict === 'PASS') res.lines.push('구성은 정상입니다. 그래도 안 된다면 구성안 밖(OS 방화벽, 서비스 포트 리스닝, DB 사용자 권한 등)을 점검하세요.');
      return res;
    }
    default: { // status
      let rs;
      if (intent.configWide) rs = report.results.filter(r => intent.rules.includes(r.ruleId));
      else {
        const focus = relatedFocus(report, intent.resources);
        rs = report.results.filter(r => focus.has(r.focus) && (!intent.rules.length || intent.rules.includes(r.ruleId)));
        if (!rs.length) rs = report.results.filter(r => focus.has(r.focus));
      }
      res.verdict = summarize(rs);
      const who = intent.configWide ? '구성안 전체' : intent.resources.map(nm).join(', ');
      const shown = rs.filter(r => res.verdict === 'PASS' ? r.status === 'PASS' : r.status === res.verdict);
      res.facts = shown.map(factOf);
      res.headline = { VIOLATION: `${who}: 규칙 위반이 있습니다.`, INSUFFICIENT: `${who}: 판단에 필요한 정보가 부족합니다.`, PASS: `${who}: 관련 규칙을 모두 만족합니다.`, NOT_APPLICABLE: `${who}: 이 질문에 해당하는 규칙 대상이 없습니다.` }[res.verdict];
      if (/느려|지연|latency/i.test(intent.question || '')) res.lines.push('접속 지연(성능)은 구성안만으로 판단할 수 없습니다. 모니터링 지표를 함께 확인하세요.');
      return res;
    }
  }
}

// ---------------------------------------------------------------- LLM 프롬프트
export function interpretPrompt(question, config, kb) {
  const vocab = vocabulary(config).map(v => `${v.id} | ${v.name} | ${v.kindLabel}`).join('\n');
  const topics = TOPICS.map(t => t.key).join(', ');
  return `너는 네이버클라우드(NCP) VPC 구성 검증 서비스의 질문 해석기다. 판정은 하지 말고 질문을 JSON으로만 바꿔라.
[구성안 자원 목록: id | 이름 | 종류]
${vocab}
[주제 키] ${topics}
[의도]
- status: 특정 자원(또는 구성 전체)이 규칙을 만족하는지 묻는 질문
- whatif: "~하면/~해도 돼?"처럼 구성을 바꾸는 가정 질문. change 필요
- flow: 두 끝점 사이 통신(접속 안 됨, 포트) 질문. flow 필요. 끝점은 자원 id 또는 "internet"
- explain: 자원 없이 규칙 자체를 묻는 질문
- not_found: 목록에 없는 자원 이름을 묻는 질문 (unknown에 그 이름)
- clarify: 무엇을 묻는지 알 수 없는 질문
- out_of_scope: AWS·NHN 등 다른 클라우드, 실시간 상태(CPU 등), NCP 네트워크와 무관한 질문 (scope: other_cloud | realtime | general)
[change 형식] {"op":"assignPublicIp","target":"서버id"} | {"op":"releasePublicIp","target":"서버id"} | {"op":"set","target":"자원id","field":"subnet|type|usage|network|multiZone|publicDomain|standbySubnet","value":"값 또는 자원id"}
[flow 형식] {"from":"id 또는 internet","to":"id 또는 internet","protocol":"TCP|UDP|ICMP","port":숫자}
목록에 없는 자원을 지어내지 말고 unknown에 넣어라. 다음 JSON 하나만 출력:
{"intent":"...","resources":["id"],"unknown":[],"topics":["주제키"],"change":null,"flow":null,"scope":null}
질문: ${question}`;
}

export function explainPrompt(question, ans) {
  const facts = ans.facts.slice(0, 12).map(f => ({ resource: f.resource, rule: f.ruleId, status: f.status, message: f.message, fix: f.fix }));
  return `너는 NCP VPC 구성 검증 결과를 고객에게 설명하는 엔지니어다. 아래 '판정'과 '근거'만 사용해서 한국어로 3~6문장 답하라.
규칙: 판정을 바꾸지 말 것. 근거에 없는 자원·규칙·수치를 만들지 말 것. "아마", "~일 수도", "것 같다" 같은 추측 표현을 쓰지 말고 단정해서 말할 것. 다른 클라우드(AWS 등) 용어를 쓰지 말 것.
질문: ${question}
판정: ${ans.verdict} (${VERDICT[ans.verdict]})
요약: ${ans.headline}
근거(JSON): ${JSON.stringify(facts)}
다음 JSON 하나만 출력: {"verdict":"${ans.verdict}","answer":"설명 문장","claims":[{"resource":"자원 이름","rule":"규칙ID","status":"PASS|VIOLATION|INSUFFICIENT"}]}`;
}

export function baselinePrompt(question, config) {
  const slim = JSON.parse(JSON.stringify(config)); delete slim.meta?.description;
  return `너는 클라우드 엔지니어다. 아래 네이버클라우드(NCP) VPC 구성안(JSON)을 보고 질문에 답하라. 별도의 검증 도구는 없다.
구성안: ${JSON.stringify(slim)}
질문: ${question}
판정은 PASS(문제 없음) | VIOLATION(규칙 위반) | INSUFFICIENT(정보 부족) | NOT_FOUND(구성안에 없는 자원) | OUT_OF_SCOPE(범위 밖) | CLARIFY(질문 불명확) | EXPLAIN(규칙 설명) 중 하나로 정하라.
다음 JSON 하나만 출력: {"verdict":"...","answer":"2~4문장 설명","claims":[{"resource":"자원 이름","status":"PASS|VIOLATION|INSUFFICIENT"}]}`;
}

export function parseJsonLoose(text) {
  if (!text) throw new Error('빈 응답');
  const t = String(text).replace(/```(json)?/g, '');
  const a = t.indexOf('{'), b = t.lastIndexOf('}');
  if (a < 0 || b < a) throw new Error('JSON을 찾을 수 없음');
  return JSON.parse(t.slice(a, b + 1));
}

// ---------------------------------------------------------------- 출력 검증 (LLM 설명이 근거와 맞는지)
const HEDGE_RE = /아마|일\s*수도|일지도|것\s*같|추정|가능성이\s*(있|높)|probably|maybe/i;
export function verifyExplanation(llm, ans, config) {
  const problems = [];
  if (!llm || typeof llm !== 'object') return { ok: false, problems: ['JSON 형식이 아님'] };
  if (llm.verdict !== ans.verdict) problems.push(`판정 불일치: LLM '${llm.verdict}' ≠ 온톨로지 '${ans.verdict}'`);
  const facts = ans.facts;
  for (const c of llm.claims || []) {
    const f = facts.find(x => x.resource === c.resource && (!c.rule || x.ruleId === c.rule));
    if (!f) problems.push(`근거에 없는 주장: ${c.resource} ${c.rule || ''} ${c.status}`);
    else if (c.status && f.status !== c.status) problems.push(`상태 불일치: ${c.resource} ${f.ruleId} LLM '${c.status}' ≠ '${f.status}'`);
  }
  const text = String(llm.answer || '');
  if (!text.trim()) problems.push('설명 문장이 비어 있음');
  if (['PASS', 'VIOLATION'].includes(ans.verdict) && HEDGE_RE.test(text)) problems.push('단정할 수 있는 판정을 추측 표현으로 말함');
  if (OTHER_CLOUD_RE.test(text)) problems.push('다른 클라우드 용어 사용');
  const names = new Set(vocabulary(config).flatMap(v => [v.id.toLowerCase(), v.name.toLowerCase()]));
  for (const f of facts) names.add(String(f.resource).toLowerCase());
  for (const m of text.toLowerCase().matchAll(/[a-z][a-z0-9]*(?:-[a-z0-9]+)+/g)) if (!names.has(m[0]) && !KNOWN_HYPHEN_TERMS.has(m[0]) && !/^kr-\d$/.test(m[0])) problems.push(`구성안에 없는 이름 '${m[0]}' 언급`);
  return { ok: problems.length === 0, problems };
}

// 일반 LLM(검증 도구 없음) 답의 판정을 온톨로지 판정과 비교
export function compareBaseline(base, ans) {
  const v = String(base?.verdict || '').toUpperCase();
  const agree = v === ans.verdict || (ans.verdict === 'NOT_APPLICABLE' && v === 'PASS');
  return { verdict: v || '(없음)', agree };
}

// ---------------------------------------------------------------- 템플릿 답변 (LLM 없이 또는 LLM 거부 시)
export function templateAnswer(ans) {
  const lines = [ans.headline];
  for (const f of ans.facts.slice(0, 8)) lines.push(`• [${f.statusKo}] ${f.resource} — ${f.rule}: ${f.message}${f.status === 'VIOLATION' && f.fix ? ` → 개선: ${f.fix}` : ''}`);
  if (ans.facts.length > 8) lines.push(`… 외 ${ans.facts.length - 8}건`);
  for (const l of ans.lines) lines.push(l);
  return lines.join('\n');
}
