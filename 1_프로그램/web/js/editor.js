// =====================================================================
// editor.js - 구성안 편집 화면 (자원 종류별 카드 + 규칙 줄 입력)
//   규칙 줄 형식
//     경로(Route)       : 목적지 대상유형 대상ID          예) 0.0.0.0/0 NATGW nat-1
//     ACG 규칙           : 프로토콜 포트 소스(또는 목적지)   예) TCP 22 203.0.113.10/32  /  TCP 80 ncloud-load-balancer
//     Network ACL 규칙   : 우선순위 프로토콜 포트 소스 허용여부 예) 10 TCP 3306 10.0.2.0/24 DENY
// =====================================================================
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export const SECTIONS = [
  { kind: 'vpcs', title: 'VPC', hint: '사설 대역(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) 안의 /16~/28',
    fields: [['id', 'ID'], ['name', '이름'], ['cidr', 'IP 주소 범위 (CIDR)']] },
  { kind: 'subnets', title: 'Subnet', hint: 'Internet Gateway Y = PUBLIC, N = PRIVATE / 용도: 일반·NAT Gateway·Load Balancer·Bare Metal',
    fields: [['id', 'ID'], ['name', '이름'], ['vpc', 'VPC', 'ref:vpcs'], ['cidr', 'CIDR'], ['zone', 'Zone', 'enum:KR-1,KR-2'], ['type', '유형', 'enum:PUBLIC,PRIVATE'], ['usage', '용도', 'enum:GEN=일반,NATGW=NAT Gateway 전용,LB=Load Balancer 전용,BM=Bare Metal 전용'], ['networkAcl', 'Network ACL', 'ref?:networkAcls']] },
  { kind: 'natGateways', title: 'NAT Gateway', hint: 'NAT Gateway 전용 Subnet에 생성, 유형은 Subnet 유형을 따름',
    fields: [['id', 'ID'], ['name', '이름'], ['subnet', 'Subnet', 'ref:subnets'], ['type', '유형', 'enum:PUBLIC=공인,PRIVATE=사설']] },
  { kind: 'routeTables', title: 'Route Table', hint: '경로 한 줄: 목적지 대상유형(NATGW/VGW/VPCPEERING) 대상ID. LOCAL·IGW 경로는 자동 생성',
    fields: [['id', 'ID'], ['name', '이름'], ['vpc', 'VPC', 'ref:vpcs'], ['supportType', '지원 유형', 'enum:PUBLIC=공인,PRIVATE=사설'], ['subnets', '연관 Subnet (쉼표)', 'list'], ['default', '기본 Route Table로 사용', 'bool'], ['removeIgwDefault', 'IGW 기본 경로 제거', 'bool'], ['routes', '경로 규칙', 'routes']] },
  { kind: 'servers', title: 'Server', hint: '인터넷 필요 여부를 비워 두면 "정보 부족"으로 판정 (없음 ≠ 아니오)',
    fields: [['id', 'ID'], ['name', '이름'], ['subnet', 'Subnet', 'ref:subnets'], ['privateIp', '사설 IP (비우면 자동)'], ['requiresInternet', '인터넷 아웃바운드', 'tri'], ['acgs', 'ACG (쉼표, 비우면 Default ACG)', 'list'], ['role', '역할 메모']] },
  { kind: 'publicIps', title: 'Public IP', hint: '할당 대상이 없으면 보유 요금만 발생 (권고)',
    fields: [['id', 'ID'], ['name', '이름'], ['address', '주소 (선택)'], ['assignedTo', '할당 대상', 'ref?:servers,natGateways']] },
  { kind: 'loadBalancers', title: 'Load Balancer', hint: 'Public IP LB는 Public LB Subnet, Private IP LB는 Private LB Subnet',
    fields: [['id', 'ID'], ['name', '이름'], ['kind', '종류', 'enum:APPLICATION,NETWORK,NETWORK_PROXY'], ['network', '네트워크', 'enum:PUBLIC=Public IP,PRIVATE=Private IP'], ['subnet', 'Subnet', 'ref:subnets'], ['listenerPort', '리스너 포트'], ['targetPort', '대상 포트'], ['targets', 'Target 서버 (쉼표)', 'list']] },
  { kind: 'cloudDbs', title: 'Cloud DB for MySQL', hint: '멀티존이면 Standby Subnet 필수(다른 Zone, 같은 유형)',
    fields: [['id', 'ID'], ['name', '이름'], ['subnet', 'Master Subnet', 'ref:subnets'], ['multiZone', '멀티존', 'bool'], ['standbySubnet', 'Standby Subnet', 'ref?:subnets'], ['publicDomain', 'Public 도메인', 'bool'], ['port', '포트'], ['acgs', 'ACG (쉼표)', 'list']] },
  { kind: 'acgs', title: 'ACG', hint: '규칙 한 줄: 프로토콜 포트 소스. 소스는 CIDR, ACG ID/이름, ncloud-load-balancer. 사용자 ACG에는 기본 규칙 없음',
    fields: [['id', 'ID'], ['name', '이름'], ['vpc', 'VPC', 'ref:vpcs'], ['default', 'Default ACG로 사용', 'bool'], ['inbound', 'Inbound 규칙', 'acg:source'], ['outbound', 'Outbound 규칙', 'acg:destination']] },
  { kind: 'networkAcls', title: 'Network ACL', hint: '규칙 한 줄: 우선순위(0~199) 프로토콜 포트 CIDR ALLOW|DENY. 규칙에 없으면 허용',
    fields: [['id', 'ID'], ['name', '이름'], ['vpc', 'VPC', 'ref:vpcs'], ['default', 'Default Network ACL로 사용', 'bool'], ['inbound', 'Inbound 규칙', 'nacl:source'], ['outbound', 'Outbound 규칙', 'nacl:destination']] },
  { kind: 'vpcPeerings', title: 'VPC Peering', hint: '단방향. TCP 양방향 통신은 반대 방향 Peering도 필요',
    fields: [['id', 'ID'], ['name', '이름'], ['requesterVpc', '요청 VPC', 'ref:vpcs'], ['accepterVpc', '수락 VPC', 'ref:vpcs']] },
  { kind: 'flows', title: '통신 요구사항', hint: '고객 요구 통신이나 장애 문의를 등록. 끝점: 자원 ID, internet, CIDR(사무실 IP 등)',
    fields: [['id', 'ID'], ['name', '설명'], ['from', '출발지'], ['to', '목적지'], ['protocol', '프로토콜', 'enum:TCP,UDP,ICMP'], ['port', '포트']] },
];

export const lines = {
  routes: { ser: rs => (rs || []).map(r => [r.destination, r.targetType, r.target].filter(Boolean).join(' ')).join('\n'),
    par: t => t.split('\n').map(l => l.trim()).filter(Boolean).map(l => { const [destination, targetType, target] = l.split(/\s+/); return { destination, targetType: (targetType || '').toUpperCase(), target: target || '' }; }) },
  acg: (peer) => ({ ser: rs => (rs || []).map(r => [r.protocol, r.ports || (r.protocol === 'ICMP' ? '-' : ''), r[peer]].join(' ')).join('\n'),
    par: t => t.split('\n').map(l => l.trim()).filter(Boolean).map(l => { const [protocol, ports, p] = l.split(/\s+/); return { protocol: (protocol || '').toUpperCase(), ports: ports === '-' ? '' : ports, [peer]: p || '' }; }) }),
  nacl: (peer) => ({ ser: rs => (rs || []).map(r => [r.priority, r.protocol, r.ports || '-', r[peer], r.action].join(' ')).join('\n'),
    par: t => t.split('\n').map(l => l.trim()).filter(Boolean).map(l => { const [priority, protocol, ports, p, action] = l.split(/\s+/); return { priority: Number(priority), protocol: (protocol || '').toUpperCase(), ports: ports === '-' ? '' : ports, [peer]: p || '', action: (action || '').toUpperCase() }; }) }),
};

function codec(type) {
  if (type === 'routes') return lines.routes;
  if (type.startsWith('acg:')) return lines.acg(type.split(':')[1]);
  if (type.startsWith('nacl:')) return lines.nacl(type.split(':')[1]);
  return null;
}

export function renderEditor(config, statusOf) {
  return SECTIONS.map(sec => {
    const rows = config[sec.kind] || [];
    return `<section class="ed-sec" id="ed-${sec.kind}"><header><h3>${esc(sec.title)} <span class="cnt">${rows.length}</span></h3><p>${esc(sec.hint)}</p><button class="btn sm" data-add="${sec.kind}">+ 추가</button></header>
      <div class="ed-cards">${rows.map((r, i) => card(sec, r, i, config, statusOf)).join('') || '<p class="empty">아직 없습니다.</p>'}</div></section>`;
  }).join('');
}

function card(sec, r, i, config, statusOf) {
  const st = statusOf ? statusOf(r.id) : 'NONE';
  return `<div class="ed-card s-${st}"><div class="ed-grid">${sec.fields.map(([key, label, type = 'text']) => field(sec.kind, i, key, label, type, r, config)).join('')}</div>
    <div class="ed-foot"><span class="st-dot s-${st}"></span><span class="muted">${esc({ VIOLATION: '규칙 위반 있음', INSUFFICIENT: '정보 부족', PASS: '정상', NOT_APPLICABLE: '해당 없음', NONE: '' }[st] || '')}</span><button class="btn ghost sm" data-del="${sec.kind}:${i}">삭제</button></div></div>`;
}

function field(kind, i, key, label, type, r, config) {
  const name = `${kind}.${i}.${key}`; const id = `f-${kind}-${i}-${key}`;
  const v = r[key];
  const wrap = (inner, wide) => `<label class="fld${wide ? ' wide' : ''}" for="${id}"><span>${esc(label)}</span>${inner}</label>`;
  if (type === 'bool') return wrap(`<input type="checkbox" id="${id}" data-f="${name}" data-t="bool" ${v ? 'checked' : ''}>`);
  if (type === 'tri') return wrap(`<select id="${id}" data-f="${name}" data-t="tri"><option value="" ${v !== true && v !== false ? 'selected' : ''}>미정 (정보 부족)</option><option value="true" ${v === true ? 'selected' : ''}>필요</option><option value="false" ${v === false ? 'selected' : ''}>불필요</option></select>`);
  if (type.startsWith('enum:')) {
    const opts = type.slice(5).split(',').map(o => o.split('='));
    return wrap(`<select id="${id}" data-f="${name}"><option value="">(미지정)</option>${opts.map(([val, lab]) => `<option value="${esc(val)}" ${String(v ?? '') === val ? 'selected' : ''}>${esc(lab || val)}</option>`).join('')}</select>`);
  }
  if (type.startsWith('ref')) {
    const kinds = type.split(':')[1].split(',');
    const opts = kinds.flatMap(k => (config[k] || []).map(x => [String(x.id), x.name || x.id]));
    const known = opts.some(([val]) => val === String(v ?? ''));
    return wrap(`<select id="${id}" data-f="${name}"><option value="">${type.startsWith('ref?') ? '(없음/기본)' : '(미지정)'}</option>${opts.map(([val, lab]) => `<option value="${esc(val)}" ${String(v ?? '') === val ? 'selected' : ''}>${esc(lab)} (${esc(val)})</option>`).join('')}${!known && v ? `<option value="${esc(v)}" selected>${esc(v)} (구성안에 없음)</option>` : ''}</select>`);
  }
  if (type === 'list') return wrap(`<input id="${id}" data-f="${name}" data-t="list" value="${esc((v || []).join(', '))}" autocomplete="off">`);
  const c = codec(type);
  if (c) return wrap(`<textarea id="${id}" data-f="${name}" data-t="${esc(type)}" rows="${Math.max(2, (v || []).length + 1)}" spellcheck="false">${esc(c.ser(v))}</textarea>`, true);
  return wrap(`<input id="${id}" data-f="${name}" value="${esc(v ?? '')}" autocomplete="off">`);
}

export function applyField(config, el) {
  const [kind, idx, key] = el.dataset.f.split('.');
  const row = config[kind][Number(idx)]; const t = el.dataset.t;
  if (t === 'bool') row[key] = el.checked;
  else if (t === 'tri') row[key] = el.value === '' ? null : el.value === 'true';
  else if (t === 'list') row[key] = el.value.split(',').map(s => s.trim()).filter(Boolean);
  else if (t && codec(t)) row[key] = codec(t).par(el.value);
  else row[key] = ['port', 'listenerPort', 'targetPort'].includes(key) && /^\d+$/.test(el.value.trim()) ? Number(el.value.trim()) : el.value.trim();
  return key;
}

export function blankRow(kind, config) {
  const n = (config[kind] || []).length + 1;
  const firstVpc = config.vpcs?.[0]?.id || '';
  const base = { vpcs: { id: `vpc-${n}`, name: `new-vpc-${n}`, cidr: '10.0.0.0/16' },
    subnets: { id: `sn-${n}`, name: `new-subnet-${n}`, vpc: firstVpc, cidr: '', zone: 'KR-1', type: 'PRIVATE', usage: 'GEN' },
    natGateways: { id: `nat-${n}`, name: `new-natgw-${n}`, subnet: '', type: 'PUBLIC' },
    routeTables: { id: `rt-${n}`, name: `new-rt-${n}`, vpc: firstVpc, supportType: 'PRIVATE', subnets: [], routes: [] },
    servers: { id: `server-${n}`, name: `server-${n}`, subnet: '', privateIp: '', requiresInternet: null, acgs: [] },
    publicIps: { id: `pip-${n}`, name: `pip-${n}`, address: '', assignedTo: '' },
    loadBalancers: { id: `lb-${n}`, name: `new-lb-${n}`, kind: 'APPLICATION', network: 'PUBLIC', subnet: '', listenerPort: 80, targetPort: 80, targets: [] },
    cloudDbs: { id: `db-${n}`, name: `new-mysql-${n}`, subnet: '', multiZone: false, publicDomain: false, port: 3306, acgs: [] },
    acgs: { id: `acg-${n}`, name: `new-acg-${n}`, vpc: firstVpc, inbound: [], outbound: [] },
    networkAcls: { id: `nacl-${n}`, name: `new-nacl-${n}`, vpc: firstVpc, inbound: [], outbound: [] },
    vpcPeerings: { id: `peer-${n}`, name: `new-peering-${n}`, requesterVpc: firstVpc, accepterVpc: '' },
    flows: { id: `flow-${n}`, name: '', from: '', to: '', protocol: 'TCP', port: '' } };
  return base[kind];
}
