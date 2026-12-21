// =====================================================================
// practice.js - 실무 업무용 도구
//   통신 경로 진단(구간별 판정), 장애 보고서 초안
//   공통 : 구성 검토 결과서(Markdown)
// 모든 문장은 검증 결과(온톨로지 판정)에서 만든다. 검증하지 않은 내용은 '구성안 밖 점검 항목'으로 따로 적는다.
// =====================================================================
import { NS } from './rdf.js';

const N = NS.ncp;
const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };

// ---------------------------------------------------------------- 통신 경로 진단 (구간별)
export function pathHops(report, flowIri, config) {
  const g = report.inferred; const nm = iri => iri ? g.label(iri) : '';
  const rs = report.results.filter(r => r.focus === flowIri);
  const val = p => g.value(flowIri, N + p);
  const srcKind = (val('srcKind') || '').replace(/"/g, ''), dstKind = (val('dstKind') || '').replace(/"/g, '');
  const from = val('flowFrom'), to = val('flowTo');
  const ss = val('srcSubnet'), ds = val('dstSubnet');
  const pick = (rule, pred) => {
    const r = rs.find(x => x.ruleId === rule); if (!r) return { status: 'NOT_APPLICABLE', msgs: [] };
    if (r.status === 'VIOLATION') { const m = r.messages.filter(pred); return m.length ? { status: 'VIOLATION', msgs: m } : { status: 'PASS', msgs: [] }; }
    if (r.status === 'INSUFFICIENT') return { status: 'INSUFFICIENT', msgs: r.messages };
    return { status: r.status, msgs: [] };
  };
  const label = (kind, iri, ext) => kind === 'RESOURCE' ? nm(iri) : ext;
  const srcText = srcKind === 'RESOURCE' ? nm(from) : (srcKind === 'ONPREM' ? '온프레미스' : '인터넷');
  const dstText = dstKind === 'RESOURCE' ? nm(to) : (dstKind === 'ONPREM' ? '온프레미스' : '인터넷');
  const hasAcg = x => x && g.objects(x, N + 'hasAcg').length > 0;
  const sameSubnet = ss && ds && ss === ds;
  const hops = [];
  hops.push({ name: '출발지', detail: srcText + (ss ? ` (${nm(ss)})` : ''), status: 'PASS', msgs: [] });
  hops.push(hasAcg(from) ? { name: '출발지 ACG · Outbound', detail: g.objects(from, N + 'hasAcg').map(nm).join(', '), ...pick('R35', m => m.startsWith('출발지')) } : { name: '출발지 ACG · Outbound', detail: '해당 없음', status: 'NOT_APPLICABLE', msgs: [] });
  hops.push(ss && !sameSubnet ? { name: '출발지 Network ACL · Outbound', detail: nm(g.value(ss, N + 'networkAcl')), ...pick('R36', m => m.startsWith('[요청·Outbound]')) } : { name: '출발지 Network ACL · Outbound', detail: sameSubnet ? '같은 Subnet (적용 안 됨)' : '해당 없음', status: 'NOT_APPLICABLE', msgs: [] });
  hops.push({ name: '라우팅', detail: routeText(report, flowIri, config), ...pick('R34', () => true) });
  hops.push(ds && !sameSubnet ? { name: '목적지 Network ACL · Inbound', detail: nm(g.value(ds, N + 'networkAcl')), ...pick('R36', m => m.startsWith('[요청·Inbound]')) } : { name: '목적지 Network ACL · Inbound', detail: sameSubnet ? '같은 Subnet (적용 안 됨)' : '해당 없음', status: 'NOT_APPLICABLE', msgs: [] });
  hops.push(hasAcg(to) ? { name: '목적지 ACG · Inbound', detail: g.objects(to, N + 'hasAcg').map(nm).join(', '), ...pick('R35', m => m.startsWith('목적지') || m.startsWith('DB')) } : { name: '목적지 ACG · Inbound', detail: g.has(to, NS.rdf + 'type', N + 'CloudDB') ? 'DB ACG 정보 없음' : '해당 없음', status: g.has(to, NS.rdf + 'type', N + 'CloudDB') ? 'INSUFFICIENT' : 'NOT_APPLICABLE', msgs: [] });
  hops.push({ name: '목적지', detail: dstText + (ds ? ` (${nm(ds)})` : ''), status: 'PASS', msgs: [] });
  const resp = pick('R36', m => m.startsWith('[응답'));
  hops.push({ name: '응답 경로', detail: 'ACG는 Stateful(자동 허용), Network ACL은 응답 방향(1024-65535)도 확인', ...resp });
  return hops;
}
function routeText(report, flowIri, config) {
  const g = report.inferred; const nm = iri => iri ? g.label(iri) : '';
  const sv = g.value(flowIri, N + 'srcVpc'), dv = g.value(flowIri, N + 'dstVpc');
  const dk = (g.value(flowIri, N + 'dstKind') || '').replace(/"/g, ''), sk = (g.value(flowIri, N + 'srcKind') || '').replace(/"/g, '');
  const ss = g.value(flowIri, N + 'srcSubnet');
  if (sv && dv && sv === dv) return `같은 VPC(${nm(sv)}) LOCAL 경로`;
  if (sv && dv) return `${nm(sv)} → ${nm(dv)} (VPC Peering 필요)`;
  if (dk === 'INTERNET' && ss) {
    const isPrivate = g.has(ss, NS.rdf + 'type', N + 'PrivateSubnet');
    const rt = g.objects(ss, N + 'routeTable')[0];
    return isPrivate ? `Private Subnet → Route Table ${nm(rt)} → NAT Gateway → 인터넷` : `Public Subnet → 공인 IP → Internet Gateway → 인터넷`;
  }
  if (sk === 'INTERNET') return '인터넷 → Internet Gateway → 공인 IP / Public Load Balancer';
  if (dk === 'ONPREM' || sk === 'ONPREM') return 'Route Table → VGW(전용선·VPN) → 온프레미스';
  return '경로 정보 부족';
}

// ---------------------------------------------------------------- 장애 보고서 초안
export const OUTSIDE_CHECKS = [
  '서버 OS 방화벽(firewalld, iptables, Windows 방화벽)과 서비스 프로세스가 해당 포트에서 대기 중인지',
  'DB 사용자 권한(접속 허용 호스트)과 계정 비밀번호',
  'NAT Gateway 세션 Timeout은 120초로 고정되어 조정할 수 없음(NCP NAT Gateway 문제 해결 가이드) — 장시간 유휴 연결이 끊기는 경우',
  '서버·Load Balancer 모니터링 지표(CPU, 네트워크 사용량)로 성능 지연 여부',
  '최근 구성 변경 이력(누가, 언제, 무엇을 바꿨는지)',
];
export function incidentReport(o, findings, config) {
  // findings: [{title, hops?, results:[{ruleLabel, focusName, messages, fix, docUrl}]}]
  const lines = [];
  lines.push(`# 장애 보고서 (초안)`, '');
  lines.push(`| 항목 | 내용 |`, `|---|---|`);
  lines.push(`| 보고서 작성일 | ${o.writtenAt || today()} |`, `| 고객사 / 서비스 | ${o.customer || '(고객사)'} / ${config.meta?.name || ''} |`, `| 장애 접수 일시 | ${o.occurredAt || '(YYYY-MM-DD HH:MM)'} |`, `| 증상 | ${o.symptom || '(고객 문의 내용)'} |`, `| 작성자 | ${o.sender || '(이름)'} (${o.org || '소속'}) |`, '');
  lines.push(`## 1. 발생 경위`, '', o.timeline || '- (접수 → 1차 확인 → 원인 파악 → 조치 순서로 시각과 함께 적습니다)', '');
  lines.push(`## 2. 원인 분석 (구성안 검증 결과)`, '');
  const vio = findings.flatMap(f => f.results.filter(r => r.status === 'VIOLATION'));
  if (!vio.length) lines.push('- 구성안 기준으로는 규칙 위반을 찾지 못했습니다. 아래 "구성안 밖 점검 항목"을 확인해야 합니다.');
  for (const f of findings) {
    if (f.hops) {
      lines.push(`### ${f.title}`, '', '| 구간 | 대상 | 판정 | 내용 |', '|---|---|---|---|');
      for (const h of f.hops) lines.push(`| ${h.name} | ${h.detail} | ${({ PASS: '통과', VIOLATION: '차단', INSUFFICIENT: '정보 부족', NOT_APPLICABLE: '-' })[h.status]} | ${h.msgs.join(' / ')} |`);
      lines.push('');
    }
    for (const r of f.results.filter(r => r.status === 'VIOLATION')) lines.push(`- **${r.ruleLabel}** (${r.focusName}): ${r.messages[0]}  \n  근거: ${r.docUrl}`);
    lines.push('');
  }
  lines.push(`## 3. 조치 내용`, '');
  const fixes = [...new Set(vio.map(r => `${r.focusName}: ${r.fix}`))];
  lines.push(...(fixes.length ? fixes.map(x => `- [ ] ${x}`) : ['- (조치 내용)']), '', '조치 후 이 도구에서 구성안을 다시 검증해 해당 규칙이 "정상"으로 바뀌었는지 확인합니다.', '');
  lines.push(`## 4. 재발 방지 대책`, '');
  lines.push('- 구성 변경(Route Table, ACG, Network ACL, NAT Gateway) 전에 변경안을 이 도구로 검증하고 결과서를 변경 요청에 첨부합니다.');
  const rules = [...new Set(vio.map(r => r.ruleLabel))];
  if (rules.length) lines.push(`- 이번 장애와 관련된 점검 규칙: ${rules.join(', ')} — 변경 체크리스트에 추가합니다.`);
  lines.push('- 고객 요구 통신(출발지·목적지·포트)을 "통신 요구사항"으로 등록해 두고, 변경 때마다 자동으로 다시 검증합니다.', '');
  lines.push(`## 5. 구성안 밖 점검 항목 (이 도구가 검증하지 않음)`, '', ...OUTSIDE_CHECKS.map(x => `- [ ] ${x}`), '');
  lines.push('> 이 보고서의 원인 분석은 입력한 구성안의 설계 규칙 검토 결과입니다. 실제 장비 상태와 로그는 별도로 확인해야 합니다.');
  return lines.join('\n');
}

// ---------------------------------------------------------------- 구성 검토 결과서 (Markdown)
export function reviewReportMarkdown(report, config, kb) {
  const c = report.counts; const meta = config.meta || {};
  const L = [];
  L.push(`# NCP VPC 구성 검토 결과서`, '', `- 구성안: ${meta.name || ''}`, `- 리전: ${meta.region || '-'}`, `- 검토일: ${today()}`, `- 검토 도구: Cloud Semantic Validator (OWL 2 RL 추론 + SHACL + SPARQL 규칙 ${kb.order.length}개)`, '');
  L.push(`## 요약`, '', `| 정상 | 규칙 위반 | 정보 부족 | 해당 없음 | 권고 |`, `|---|---|---|---|---|`, `| ${c.PASS} | ${c.VIOLATION} | ${c.INSUFFICIENT} | ${c.NOT_APPLICABLE} | ${c.advisories} |`, '');
  if (meta.description) L.push(`> ${meta.description}`, '');
  const sec = (title, rows) => {
    L.push(`## ${title}`, '');
    if (!rows.length) { L.push('- 없음', ''); return; }
    L.push('| 규칙 | 대상 | 내용 | 개선 방법 | 근거 |', '|---|---|---|---|---|');
    for (const r of rows) L.push(`| ${r.ruleLabel} | ${r.focusName} | ${r.messages.join('<br>')} | ${r.status === 'VIOLATION' ? r.fix : ''} | [${r.basis}](${r.docUrl}) |`);
    L.push('');
  };
  sec('규칙 위반', report.results.filter(r => r.status === 'VIOLATION'));
  sec('정보 부족 (추가 확인 필요)', report.results.filter(r => r.status === 'INSUFFICIENT'));
  const adv = report.results.filter(r => r.advisories.length);
  L.push('## 권고', '', ...(adv.length ? adv.map(r => `- ${r.ruleLabel} (${r.focusName}): ${r.advisories.join(' / ')}`) : ['- 없음']), '');
  L.push('## 해당 없음', '', ...report.results.filter(r => r.status === 'NOT_APPLICABLE').map(r => `- ${r.ruleLabel}: ${r.messages[0]}`), '');
  L.push('## 검증 방법', '', `- 입력 트리플 ${report.stats.asserted}개, TBox ${report.stats.tbox}개, 추론으로 추가된 트리플 ${report.stats.inferred}개 (OWL 2 RL 규칙, ${report.stats.rounds}회 반복)`, `- SHACL 구조 검증 후 SPARQL 질의 ${report.stats.queries}개 실행, 소요 ${report.stats.ms.total}ms`, '- 판정: 위반 결과가 있으면 규칙 위반, 필요한 값이 없으면 정보 부족(값이 없는 것을 거짓으로 보지 않음), 대상이 없으면 해당 없음', '');
  L.push('> 이 결과서는 입력한 구성안의 설계 규칙을 검토한 것이며, 실제 클라우드 자원의 가동 상태·통신 성공 여부·보안 전체를 보증하지 않습니다.');
  return L.join('\n');
}
