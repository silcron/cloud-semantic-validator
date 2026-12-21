// =====================================================================
// diagram.js - 구성도(지식 그래프의 자원 관계) SVG 그리기
//   VPC → Zone → Subnet → 자원(서버·NAT·LB·DB), Internet Gateway, VPC Peering, 통신 요구사항 화살표
//   자원 테두리 색 = 그 자원의 가장 나쁜 판정 (위반 > 정보 부족 > 정상)
// =====================================================================
import { iriOf } from './model.js';

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const CHIP_W = 156, CHIP_H = 38, GAP = 10, SUB_W = CHIP_W * 2 + GAP * 3, HEAD = 52, VPC_HEAD = 56, PAD = 18;
const ICON = { servers: 'SRV', natGateways: 'NAT', loadBalancers: 'LB', cloudDbs: 'DB' };

export function renderTopology(config, report, opts = {}) {
  const st = iri => report ? (report.perResource.get(iri) || 'NONE') : 'NONE';
  const vpcs = config.vpcs || [];
  const subnets = config.subnets || [];
  const bySubnet = new Map();
  const put = (sid, kind, r) => { if (!bySubnet.has(sid)) bySubnet.set(sid, []); bySubnet.get(sid).push({ kind, r }); };
  for (const k of ['loadBalancers', 'natGateways', 'servers', 'cloudDbs']) for (const r of config[k] || []) put(String(r.subnet || ''), k, r);
  const rtOf = new Map();
  for (const rt of config.routeTables || []) for (const s of rt.subnets || []) rtOf.set(String(s), rt.name || rt.id);
  const pos = new Map(); // id -> {x,y,w,h}
  const parts = []; const overlay = [];
  let x = PAD; const top = 96; let maxH = 0;

  const internet = { x: 0, y: 18, w: 160, h: 40 };
  for (const v of vpcs) {
    const vSubs = subnets.filter(s => s.vpc === v.id);
    const zones = [...new Set(vSubs.map(s => s.zone || '(Zone 미지정)'))].sort();
    if (!zones.length) zones.push('KR-1');
    const orderKey = s => (s.type === 'PUBLIC' ? 0 : 1) * 10 + ({ LB: 0, NATGW: 1, GEN: 2, BM: 3 }[s.usage] ?? 4);
    const cols = zones.map(z => vSubs.filter(s => (s.zone || '(Zone 미지정)') === z).sort((a, b) => orderKey(a) - orderKey(b)));
    const vx = x; const vw = cols.length * (SUB_W + GAP * 2) + GAP * 2;
    let colX = vx + GAP * 2; let vh = 0;
    cols.forEach((col, ci) => {
      let y = top + VPC_HEAD + 26;
      parts.push(`<text x="${colX}" y="${top + VPC_HEAD + 14}" class="zt">${esc(zones[ci])}</text>`);
      for (const s of col) {
        const items = bySubnet.get(String(s.id)) || [];
        const rows = Math.max(1, Math.ceil(items.length / 2));
        const h = HEAD + rows * (CHIP_H + GAP) + GAP;
        const iri = iriOf(s.id);
        pos.set(String(s.id), { x: colX, y, w: SUB_W, h });
        const pub = s.type === 'PUBLIC';
        parts.push(`<g class="node sub ${pub ? 'pub' : s.type === 'PRIVATE' ? 'priv' : 'unk'} s-${st(iri)}" data-iri="${esc(iri)}" tabindex="0"><rect x="${colX}" y="${y}" width="${SUB_W}" height="${h}" rx="10"/>
          <text x="${colX + 12}" y="${y + 20}" class="t1">${esc(s.name || s.id)}</text>
          <text x="${colX + 12}" y="${y + 38}" class="t2">${esc(s.cidr || 'CIDR 없음')} · ${esc(s.type || '유형 없음')} · ${esc({ GEN: '일반', NATGW: 'NAT 전용', LB: 'LB 전용', BM: 'BM 전용' }[s.usage] || s.usage || '용도 없음')}</text>
          <text x="${colX + SUB_W - 12}" y="${y + 20}" class="t2" text-anchor="end">RT: ${esc(rtOf.get(String(s.id)) || '기본')}</text></g>`);
        items.forEach((it, k) => {
          const cx = colX + GAP + (k % 2) * (CHIP_W + GAP), cy = y + HEAD + Math.floor(k / 2) * (CHIP_H + GAP);
          const rid = String(it.r.id); const riri = iriOf(rid);
          pos.set(rid, { x: cx, y: cy, w: CHIP_W, h: CHIP_H });
          const hasPip = (config.publicIps || []).some(p => p.assignedTo === rid);
          parts.push(`<g class="node chip k-${it.kind} s-${st(riri)}" data-iri="${esc(riri)}" tabindex="0"><rect x="${cx}" y="${cy}" width="${CHIP_W}" height="${CHIP_H}" rx="7"/>
            <text x="${cx + 10}" y="${cy + 24}" class="ic">${ICON[it.kind]}</text>
            <text x="${cx + 42}" y="${cy + 17}" class="t1 sm">${esc((it.r.name || rid).slice(0, 17))}</text>
            <text x="${cx + 42}" y="${cy + 31}" class="t2 sm">${esc(it.kind === 'servers' ? (it.r.privateIp || 'IP 자동') : it.kind === 'loadBalancers' ? (it.r.network || '') + ' ' + (it.r.listenerPort || '') : it.kind === 'natGateways' ? (it.r.type || '유형 없음') : (it.r.multiZone ? '멀티존' : '단일 존'))}${hasPip ? ' · 공인 IP' : ''}</text></g>`);
        });
        y += h + GAP * 1.5;
      }
      vh = Math.max(vh, y - top);
      colX += SUB_W + GAP * 2;
    });
    vh = Math.max(vh, VPC_HEAD + 80);
    const viri = iriOf(v.id);
    pos.set(String(v.id), { x: vx, y: top, w: vw, h: VPC_HEAD });
    parts.unshift(`<g class="node vpc s-${st(viri)}" data-iri="${esc(viri)}" tabindex="0"><rect x="${vx}" y="${top}" width="${vw}" height="${vh}" rx="14"/>
      <text x="${vx + 16}" y="${top + 26}" class="t1 lg">${esc(v.name || v.id)}</text>
      <text x="${vx + 16}" y="${top + 44}" class="t2">VPC · ${esc(v.cidr || 'CIDR 없음')}</text>
      <rect x="${vx + vw / 2 - 34}" y="${top - 12}" width="68" height="24" rx="12" class="igw"/><text x="${vx + vw / 2}" y="${top + 4}" class="t2 igwt" text-anchor="middle">IGW</text></g>`);
    overlay.push(`<line x1="${vx + vw / 2}" y1="${top - 12}" x2="${vx + vw / 2}" y2="${internet.y + internet.h}" class="link"/>`);
    maxH = Math.max(maxH, vh);
    x += vw + PAD * 2;
  }
  const W = Math.max(x, 480), H = top + maxH + PAD * 2;
  internet.x = W / 2 - internet.w / 2;
  // 인터넷 연결선은 VPC IGW에서 인터넷 노드로 다시 맞춘다
  const ov = overlay.map(l => l.replace(/x2="[^"]+"/, `x2="${W / 2}"`));
  // VPC Peering
  for (const p of config.vpcPeerings || []) {
    const a = pos.get(String(p.requesterVpc)), b = pos.get(String(p.accepterVpc)); if (!a || !b) continue;
    const y = top + 30; const x1 = a.x + (a.x < b.x ? a.w : 0), x2 = b.x + (a.x < b.x ? 0 : b.w);
    const piri = iriOf(p.id);
    ov.push(`<g class="node peer s-${st(piri)}" data-iri="${esc(piri)}"><path d="M${x1},${y} L${x2},${y}" class="peerl" marker-end="url(#ah)"/><text x="${(x1 + x2) / 2}" y="${y - 8}" text-anchor="middle" class="t2">${esc(p.name || p.id)}</text></g>`);
  }
  // 통신 요구사항
  if (opts.showFlows && report) {
    const flowSt = new Map();
    for (const r of report.results) if (r.focusKind === 'flows' && ['R34', 'R35', 'R36'].includes(r.ruleId)) {
      const cur = flowSt.get(r.focus); const rank = { VIOLATION: 3, INSUFFICIENT: 2, PASS: 1, NOT_APPLICABLE: 0 };
      if (!cur || rank[r.status] > rank[cur]) flowSt.set(r.focus, r.status);
    }
    const flows = [...(config.flows || []).map(f => ({ ...f, iri: iriOf(f.id) }))];
    for (const lb of config.loadBalancers || []) for (const t of lb.targets || []) flows.push({ from: lb.id, to: t, iri: `${iriOf(lb.id)}__flow_${String(t).replace(/[^A-Za-z0-9_\-]/g, '_')}`, auto: true });
    let k = 0;
    for (const f of flows) {
      const pt = id => {
        if (/^(internet|인터넷|0\.0\.0\.0\/0)$/i.test(String(id))) return { x: W / 2, y: internet.y + internet.h, ext: true };
        if (/^\d/.test(String(id))) return { x: W / 2 + 120, y: internet.y + internet.h, ext: true };
        const p = pos.get(String(id)); return p ? { x: p.x + p.w / 2, y: p.y + p.h / 2 } : null;
      };
      const a = pt(f.from), b = pt(f.to); if (!a || !b) continue;
      const s = flowSt.get(f.iri) || 'NONE'; const bend = 40 + (k++ % 4) * 18;
      const mx = (a.x + b.x) / 2 + (a.x === b.x ? bend : 0), my = (a.y + b.y) / 2 - bend;
      ov.push(`<path d="M${a.x},${a.y} Q${mx},${my} ${b.x},${b.y}" class="flow f-${s}${f.auto ? ' auto' : ''}" marker-end="url(#ah-${s})" data-iri="${esc(f.iri)}"><title>${esc(f.name || (f.from + ' → ' + f.to))}</title></path>`);
    }
  }
  const marker = s => `<marker id="ah-${s}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="mk-${s}"/></marker>`;
  return `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="topo" role="img" aria-label="구성도">
    <defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="mk-NONE"/></marker>${['PASS', 'VIOLATION', 'INSUFFICIENT', 'NOT_APPLICABLE', 'NONE'].map(marker).join('')}</defs>
    <g class="node inet"><rect x="${internet.x}" y="${internet.y}" width="${internet.w}" height="${internet.h}" rx="20"/><text x="${W / 2}" y="${internet.y + 25}" text-anchor="middle" class="t1">인터넷</text></g>
    ${parts.join('')}${ov.join('')}</svg>`;
}
