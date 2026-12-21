// =====================================================================
// model.js - 구성안(JSON) → RDF ABox 변환 (Lifting)
//
// 사용자가 입력한 구성안의 값은 그대로 트리플로 옮기고, 검증에 필요한 계산값
// (CIDR 시작/끝 정수, 넷마스크, 사설 대역 여부, 사용 가능 IP 수, 포트 범위)을 함께 기록한다.
// NCP가 자동으로 만드는 자원(기본 Route Table과 자동 경로, Default ACG, Default Network ACL,
// Internet Gateway)은 공식 문서에 적힌 동작대로 추가하고 autoCreated true 로 표시한다.
// 존재하지 않는 자원을 가리키는 참조는 트리플로 만들지 않고 ncp:dangling 으로 남긴다
// (개방 세계 가정에서 rdfs:range 가 없는 자원을 만들어 내는 것을 막기 위함).
// =====================================================================
import { Graph, NS, RDF_TYPE, literal, intLit, boolLit } from './rdf.js';
import { parseCIDR, parseIPv4, usableIps } from './cidr.js';

const N = NS.ncp, R = NS.rdfs, T = RDF_TYPE;
const MAX_IP = 4294967295;
export const ENUM = {
  exposure: { PUBLIC: N + 'PUBLIC', PRIVATE: N + 'PRIVATE' },
  usage: { GEN: N + 'Usage_GEN', NATGW: N + 'Usage_NATGW', LB: N + 'Usage_LB', BM: N + 'Usage_BM' },
  target: { LOCAL: N + 'LOCAL', IGW: N + 'IGW', NATGW: N + 'NATGW', VGW: N + 'VGW', VPCPEERING: N + 'VPCPEERING' },
  zone: { 'KR-1': N + 'KR-1', 'KR-2': N + 'KR-2' },
  protocols: ['TCP', 'UDP', 'ICMP', 'ALL'],
  lbKinds: ['APPLICATION', 'NETWORK', 'NETWORK_PROXY'],
};
export const KINDS = {
  vpcs: { cls: 'VPC', label: 'VPC' }, subnets: { cls: 'Subnet', label: 'Subnet' },
  natGateways: { cls: 'NatGateway', label: 'NAT Gateway' }, routeTables: { cls: 'RouteTable', label: 'Route Table' },
  servers: { cls: 'Server', label: 'Server' }, publicIps: { cls: 'PublicIP', label: 'Public IP' },
  loadBalancers: { cls: 'LoadBalancer', label: 'Load Balancer' }, cloudDbs: { cls: 'CloudDB', label: 'Cloud DB' },
  acgs: { cls: 'AccessControlGroup', label: 'ACG' }, networkAcls: { cls: 'NetworkAcl', label: 'Network ACL' },
  vpcPeerings: { cls: 'VpcPeering', label: 'VPC Peering' }, flows: { cls: 'CommunicationRequirement', label: '통신 요구사항' },
};

export const iriOf = id => NS.cfg + String(id).replace(/[^A-Za-z0-9_\-]/g, '_');
const str = v => (v === undefined || v === null) ? '' : String(v).trim();

export function parsePorts(text, protocol) {
  const p = str(text);
  if (protocol === 'ICMP' || protocol === 'ALL') {
    if (!p || protocol === 'ICMP') return { from: 0, to: 65535 };
  }
  if (!p) return { error: '포트가 비어 있습니다' };
  const m = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/.exec(p);
  if (!m) return { error: `포트 '${p}'는 단일 번호 또는 범위(예: 8000-8080) 형식이 아닙니다` };
  const a = Number(m[1]), b = Number(m[2] ?? m[1]);
  if (a < 1 || b > 65535 || a > b) return { error: `포트 '${p}'는 1~65535 범위의 올바른 범위가 아닙니다` };
  return { from: a, to: b };
}

export function liftConfig(cfg) {
  const g = new Graph();
  const issues = [];
  const index = new Map();      // id -> {kind, iri, data, name}
  const add = (s, p, o) => g.add(s, p, o);
  const C = cfg || {};
  const list = k => Array.isArray(C[k]) ? C[k] : [];

  // ---------- 0) ID 색인과 중복 검사 ----------
  for (const k of Object.keys(KINDS)) {
    list(k).forEach((r, i) => {
      const id = str(r.id) || `${k}-${i + 1}`;
      if (index.has(id)) issues.push({ id, rule: 'R06', status: 'VIOLATION', message: `ID '${id}'가 중복되었습니다 (${KINDS[index.get(id).kind].label}, ${KINDS[k].label}).` });
      else index.set(id, { kind: k, iri: iriOf(id), data: r, name: str(r.name) || id });
    });
  }
  const ref = (id, kinds) => { const e = index.get(str(id)); return e && (!kinds || kinds.includes(e.kind)) ? e : null; };
  const refAny = id => index.get(str(id)) || null;
  const dangling = (s, prop, id) => add(s, N + 'dangling', literal(`${prop}=${id}`));
  const link = (s, p, id, kinds) => {
    const v = str(id); if (!v) return null;
    const e = kinds ? (ref(v, kinds) || refAny(v)) : refAny(v);
    if (!e) { dangling(s, p.replace(N, ''), v); return null; }
    add(s, p, e.iri); return e;
  };
  const base = (k, r, i) => {
    const id = str(r.id) || `${k}-${i + 1}`; const e = index.get(id);
    const s = iriOf(id);
    add(s, T, N + KINDS[k].cls); add(s, N + 'resourceId', literal(id));
    add(s, R + 'label', literal(str(r.name) || id));
    return { s, id, e };
  };
  function cidrProps(s, text, propName) {
    const v = str(text);
    if (!v) return null;
    add(s, N + propName, literal(v));
    const c = parseCIDR(v);
    add(s, N + 'cidrValid', boolLit(c.valid));
    if (!c.valid) { add(s, N + 'cidrError', literal(c.error)); return null; }
    add(s, N + 'netStart', intLit(c.start)); add(s, N + 'netEnd', intLit(c.end));
    add(s, N + 'prefixLength', intLit(c.prefix)); add(s, N + 'inPrivateRange', boolLit(c.inPrivate));
    return c;
  }

  // ---------- 1) 구성안 ----------
  const conf = NS.cfg + '_configuration';
  const region = str(C.meta?.region);
  add(conf, T, N + 'Configuration'); add(conf, R + 'label', literal(str(C.meta?.name) || '구성안'));
  if (region) add(conf, N + 'region', literal(region));

  // ---------- 2) VPC + 자동 생성 자원 ----------
  const vpcInfo = new Map(); // id -> {s, cidr, name, defaultRt:{PUBLIC,PRIVATE}, defaultAcg, defaultNacl}
  list('vpcs').forEach((r, i) => {
    const { s, id } = base('vpcs', r, i);
    if (region) add(s, N + 'region', literal(region));
    const c = cidrProps(s, r.cidr, 'cidr');
    const name = str(r.name) || id;
    const igw = s + '__igw';
    add(igw, T, N + 'InternetGateway'); add(igw, R + 'label', literal(`${name} Internet Gateway`)); add(igw, N + 'autoCreated', boolLit(true));
    add(s, N + 'hasInternetGateway', igw);
    vpcInfo.set(id, { s, cidr: c, cidrText: str(r.cidr), name, igw, defaultRt: {}, defaultAcg: null, defaultNacl: null });
  });

  // ---------- 3) Network ACL (사용자 정의 + Default) ----------
  function securityRules(owner, rules, dir, kind, ownerId) {
    (rules || []).forEach((rr, k) => {
      const rs = `${owner}__${dir === 'INBOUND' ? 'in' : 'out'}${k + 1}`;
      add(rs, T, N + (kind === 'acg' ? 'AcgRule' : 'NaclRule'));
      add(owner, N + 'hasRule', rs);
      add(rs, N + 'direction', N + dir);
      add(rs, N + 'autoCreated', boolLit(!!rr.auto));
      const proto = str(rr.protocol).toUpperCase() || (kind === 'acg' ? '' : 'ALL');
      const peerText = str(dir === 'INBOUND' ? rr.source : rr.destination);
      add(rs, R + 'label', literal(`${dir === 'INBOUND' ? 'IN' : 'OUT'} ${proto || '?'} ${str(rr.ports) || (proto === 'ICMP' || proto === 'ALL' ? '전체' : '?')} ${peerText || '?'}${kind === 'nacl' ? ' ' + (str(rr.action).toUpperCase() || '?') : ''}`));
      const errs = [];
      if (!ENUM.protocols.includes(proto)) errs.push(`프로토콜 '${rr.protocol ?? ''}'는 TCP/UDP/ICMP${kind === 'nacl' ? '/ALL' : ''} 중 하나여야 합니다`);
      else {
        add(rs, N + 'protocol', literal(proto));
        const pr = parsePorts(rr.ports, proto);
        if (pr.error) errs.push(pr.error); else { add(rs, N + 'portFrom', intLit(pr.from)); add(rs, N + 'portTo', intLit(pr.to)); }
      }
      if (kind === 'nacl') {
        const act = str(rr.action).toUpperCase();
        if (act === 'ALLOW' || act === 'DENY') add(rs, N + 'action', N + act); else errs.push(`허용 여부 '${rr.action ?? ''}'는 ALLOW 또는 DENY여야 합니다`);
        if (str(rr.priority) === '' || !/^-?\d+$/.test(str(rr.priority))) errs.push('우선순위가 숫자가 아닙니다');
        else add(rs, N + 'priority', intLit(Number(rr.priority)));
      }
      if (!peerText) errs.push(dir === 'INBOUND' ? '접근 소스가 비어 있습니다' : '목적지가 비어 있습니다');
      else if (/^\d/.test(peerText)) {
        const c = parseCIDR(peerText.includes('/') ? peerText : peerText + '/32');
        if (!c.valid) errs.push(c.error);
        else { add(rs, N + 'peerCidr', literal(c.text)); add(rs, N + 'peerStart', intLit(c.start)); add(rs, N + 'peerEnd', intLit(c.end)); }
      } else if (kind === 'acg' && peerText.toLowerCase() === 'ncloud-load-balancer') {
        add(rs, N + 'peerLoadBalancer', boolLit(true));
      } else if (kind === 'acg') {
        const target = ref(peerText, ['acgs']) || [...index.values()].find(e => e.kind === 'acgs' && e.name === peerText)
          || (peerText === 'self' ? { iri: owner } : null);
        if (target) add(rs, N + 'peerAcg', target.iri); else add(rs, N + 'dangling', literal(`peerAcg=${peerText}`));
      } else errs.push(`'${peerText}'는 CIDR 형식이 아닙니다`);
      if (errs.length) add(rs, N + 'ruleError', literal(errs.join(' / ')));
    });
  }
  list('networkAcls').forEach((r, i) => {
    const { s, id } = base('networkAcls', r, i);
    const v = link(s, N + 'inVpc', r.vpc, ['vpcs']);
    if (r.default) { add(s, T, N + 'DefaultNetworkAcl'); add(s, N + 'isDefault', boolLit(true)); if (v && vpcInfo.get(str(r.vpc))) vpcInfo.get(str(r.vpc)).defaultNacl = s; }
    securityRules(s, r.inbound, 'INBOUND', 'nacl', id);
    securityRules(s, r.outbound, 'OUTBOUND', 'nacl', id);
  });
  for (const [, v] of vpcInfo) if (!v.defaultNacl) {
    const s = v.s + '__default_nacl';
    add(s, T, N + 'NetworkAcl'); add(s, T, N + 'DefaultNetworkAcl'); add(s, N + 'isDefault', boolLit(true)); add(s, N + 'autoCreated', boolLit(true));
    add(s, N + 'inVpc', v.s); add(s, R + 'label', literal(`${v.name}-default-network-acl`));
    v.defaultNacl = s; // 규칙 없음 = 기본 허용 (공식 문서: 기본적으로 허용 규칙 적용)
  }

  // ---------- 4) ACG (사용자 정의 + Default ACG) ----------
  list('acgs').forEach((r, i) => {
    const { s, id } = base('acgs', r, i);
    const v = link(s, N + 'inVpc', r.vpc, ['vpcs']);
    if (r.default) { add(s, T, N + 'DefaultAcg'); add(s, N + 'isDefault', boolLit(true)); if (v && vpcInfo.get(str(r.vpc))) vpcInfo.get(str(r.vpc)).defaultAcg = s; }
    securityRules(s, r.inbound, 'INBOUND', 'acg', id);
    securityRules(s, r.outbound, 'OUTBOUND', 'acg', id);
  });
  for (const [, v] of vpcInfo) if (!v.defaultAcg) {
    // 공식 문서(서버 사양 - ACG 사양): Inbound 모두 차단, Outbound 모두 허용, 같은 Default ACG 서버끼리 양방향 허용
    const s = v.s + '__default_acg';
    add(s, T, N + 'AccessControlGroup'); add(s, T, N + 'DefaultAcg'); add(s, N + 'isDefault', boolLit(true)); add(s, N + 'autoCreated', boolLit(true));
    add(s, N + 'inVpc', v.s); add(s, R + 'label', literal(`${v.name}-default-acg`));
    securityRules(s, [{ protocol: 'ALL', source: 'self', auto: true }], 'INBOUND', 'acg');
    securityRules(s, [{ protocol: 'ALL', destination: '0.0.0.0/0', auto: true }], 'OUTBOUND', 'acg');
    v.defaultAcg = s;
  }

  // ---------- 5) Subnet ----------
  const subnetInfo = new Map();
  list('subnets').forEach((r, i) => {
    const { s, id } = base('subnets', r, i);
    const ve = link(s, N + 'inVpc', r.vpc, ['vpcs']);
    const c = cidrProps(s, r.cidr, 'cidr');
    if (c) add(s, N + 'usableIpCount', intLit(usableIps(c.prefix)));
    const t = str(r.type).toUpperCase(); if (ENUM.exposure[t]) add(s, N + 'subnetType', ENUM.exposure[t]);
    const u = str(r.usage).toUpperCase(); if (ENUM.usage[u]) add(s, N + 'usage', ENUM.usage[u]);
    const z = str(r.zone).toUpperCase(); if (ENUM.zone[z]) add(s, N + 'inZone', ENUM.zone[z]); else if (z) add(s, N + 'dangling', literal(`inZone=${z}`));
    const vi = ve ? vpcInfo.get(str(r.vpc)) : null;
    if (str(r.networkAcl)) link(s, N + 'networkAcl', r.networkAcl, ['networkAcls']);
    else if (vi) add(s, N + 'networkAcl', vi.defaultNacl);
    subnetInfo.set(id, { s, cidr: c, type: ENUM.exposure[t] ? t : null, vpc: ve ? str(r.vpc) : null });
  });

  // ---------- 6) NAT Gateway ----------
  list('natGateways').forEach((r, i) => {
    const { s } = base('natGateways', r, i);
    link(s, N + 'inSubnet', r.subnet, ['subnets']);
    const t = str(r.type).toUpperCase(); if (ENUM.exposure[t]) add(s, N + 'natType', ENUM.exposure[t]);
  });

  // ---------- 7) VPC Peering ----------
  list('vpcPeerings').forEach((r, i) => {
    const { s } = base('vpcPeerings', r, i);
    link(s, N + 'requesterVpc', r.requesterVpc, ['vpcs']);
    link(s, N + 'accepterVpc', r.accepterVpc, ['vpcs']);
  });

  // ---------- 8) Route Table + 경로 ----------
  const associated = new Set();
  const addRoute = (rt, key, dest, ttype, targetIri, auto, label) => {
    const rs = `${rt}__${key}`;
    add(rs, T, N + 'Route'); add(rt, N + 'hasRoute', rs);
    add(rs, R + 'label', literal(label));
    if (str(dest)) { cidrProps(rs, dest, 'destination'); }
    if (ttype) add(rs, N + 'targetType', ttype);
    if (targetIri) add(rs, N + 'target', targetIri);
    add(rs, N + 'autoCreated', boolLit(auto));
    return rs;
  };
  const autoRoutes = (rt, vi, publicType, removeIgw) => {
    if (vi && vi.cidr) addRoute(rt, 'local', vi.cidrText, ENUM.target.LOCAL, vi.s, true, `LOCAL ${vi.cidrText}`);
    if (publicType && !removeIgw) addRoute(rt, 'igw', '0.0.0.0/0', ENUM.target.IGW, vi ? vi.igw : null, true, 'IGW 0.0.0.0/0');
  };
  list('routeTables').forEach((r, i) => {
    const { s, id } = base('routeTables', r, i);
    const ve = link(s, N + 'inVpc', r.vpc, ['vpcs']);
    const vi = ve ? vpcInfo.get(str(r.vpc)) : null;
    const t = str(r.supportType).toUpperCase(); if (ENUM.exposure[t]) add(s, N + 'supportType', ENUM.exposure[t]);
    if (r.default) { add(s, T, N + 'DefaultRouteTable'); add(s, N + 'isDefault', boolLit(true)); if (vi && ENUM.exposure[t]) vi.defaultRt[t] = s; }
    for (const sid of (r.subnets || [])) { const e = link(s, N + 'associatedSubnet', sid, ['subnets']); if (e) associated.add(str(sid)); }
    autoRoutes(s, vi, t === 'PUBLIC', !!r.removeIgwDefault);
    (r.routes || []).forEach((rt, k) => {
      const tt = str(rt.targetType).toUpperCase();
      const rs = `${s}__r${k + 1}`;
      add(rs, N + 'resourceId', literal(`${id}#${k + 1}`));
      addRoute(s, 'r' + (k + 1), rt.destination, ENUM.target[tt] || null, null, false, `${str(r.name) || id} #${k + 1} ${str(rt.destination) || '?'} → ${tt || '?'} ${str(rt.target)}`);
      if (tt === 'VGW') { if (str(rt.target)) add(rs, R + 'comment', literal(`VGW: ${str(rt.target)}`)); }
      else if (str(rt.target)) link(rs, N + 'target', rt.target);
      else if (tt === 'IGW' && vi) add(rs, N + 'target', vi.igw);
    });
  });
  // 자동 생성 기본 Route Table (사용자가 default 로 정의하지 않은 유형만)
  for (const [vid, vi] of vpcInfo) for (const t of ['PUBLIC', 'PRIVATE']) {
    if (vi.defaultRt[t]) continue;
    const s = `${vi.s}__default_${t.toLowerCase()}_rt`;
    add(s, T, N + 'RouteTable'); add(s, T, N + 'DefaultRouteTable'); add(s, N + 'isDefault', boolLit(true)); add(s, N + 'autoCreated', boolLit(true));
    add(s, N + 'inVpc', vi.s); add(s, N + 'supportType', ENUM.exposure[t]);
    add(s, R + 'label', literal(`${vi.name}-default-${t.toLowerCase()}-table`));
    autoRoutes(s, vi, t === 'PUBLIC', false);
    vi.defaultRt[t] = s;
  }
  // 명시적으로 연관하지 않은 Subnet → 같은 유형의 기본 Route Table
  for (const [sid, si] of subnetInfo) {
    if (associated.has(sid) || !si.vpc || !si.type) continue;
    const vi = vpcInfo.get(si.vpc); if (!vi) continue;
    add(vi.defaultRt[si.type], N + 'associatedSubnet', si.s);
  }

  // ---------- 9) Server ----------
  const serverRange = new Map();
  list('servers').forEach((r, i) => {
    const { s, id } = base('servers', r, i);
    const se = link(s, N + 'inSubnet', r.subnet, ['subnets']);
    const ip = str(r.privateIp);
    let range = null;
    if (ip) {
      add(s, N + 'privateIp', literal(ip));
      const p = parseIPv4(ip);
      if (p.ok) { add(s, N + 'ipNum', intLit(p.num)); range = [p.num, p.num]; } else add(s, N + 'ipError', literal(p.error));
    }
    if (!range && se) { const si = subnetInfo.get(str(r.subnet)); if (si && si.cidr) range = [si.cidr.start, si.cidr.end]; }
    if (range) serverRange.set(id, range);
    if (r.requiresInternet === true || r.requiresInternet === false) add(s, N + 'requiresInternetOutbound', boolLit(r.requiresInternet));
    if (str(r.role)) add(s, R + 'comment', literal(str(r.role)));
    applyAcgs(s, r.acgs, se ? subnetInfo.get(str(r.subnet)) : null, true);
  });
  function applyAcgs(s, acgs, si, useDefault) {
    const ids = (acgs || []).map(str).filter(Boolean);
    if (ids.length) for (const a of ids) link(s, N + 'hasAcg', a, ['acgs']);
    else if (useDefault && si && si.vpc && vpcInfo.get(si.vpc)) add(s, N + 'hasAcg', vpcInfo.get(si.vpc).defaultAcg);
  }

  // ---------- 10) Public IP ----------
  list('publicIps').forEach((r, i) => {
    const { s } = base('publicIps', r, i);
    if (str(r.address)) add(s, N + 'ipAddress', literal(str(r.address)));
    if (str(r.assignedTo)) link(s, N + 'assignedTo', r.assignedTo);
  });

  // ---------- 11) Load Balancer ----------
  const lbInfo = new Map();
  list('loadBalancers').forEach((r, i) => {
    const { s, id } = base('loadBalancers', r, i);
    const se = link(s, N + 'inSubnet', r.subnet, ['subnets']);
    const nt = str(r.network).toUpperCase(); if (ENUM.exposure[nt]) add(s, N + 'networkType', ENUM.exposure[nt]);
    if (str(r.kind)) add(s, N + 'lbKind', literal(str(r.kind).toUpperCase()));
    if (str(r.listenerPort)) add(s, N + 'listenerPort', intLit(Number(r.listenerPort)));
    if (str(r.targetPort)) add(s, N + 'targetPort', intLit(Number(r.targetPort)));
    const targets = [];
    for (const t of (r.targets || [])) { const e = link(s, N + 'lbTarget', t, ['servers']); if (e) targets.push(str(t)); }
    const si = se ? subnetInfo.get(str(r.subnet)) : null;
    lbInfo.set(id, { s, range: si && si.cidr ? [si.cidr.start, si.cidr.end] : null, targets, data: r, name: str(r.name) || id, network: nt });
  });

  // ---------- 12) Cloud DB ----------
  const dbRange = new Map();
  list('cloudDbs').forEach((r, i) => {
    const { s, id } = base('cloudDbs', r, i);
    const se = link(s, N + 'inSubnet', r.subnet, ['subnets']);
    if (str(r.standbySubnet)) link(s, N + 'standbySubnet', r.standbySubnet, ['subnets']);
    add(s, N + 'multiZone', boolLit(!!r.multiZone));
    add(s, N + 'publicDomain', boolLit(!!r.publicDomain));
    add(s, N + 'dbPort', intLit(Number(r.port) || 3306));
    const si = se ? subnetInfo.get(str(r.subnet)) : null;
    if (si && si.cidr) dbRange.set(id, [si.cidr.start, si.cidr.end]);
    applyAcgs(s, r.acgs, si, false);
  });

  // ---------- 13) 통신 요구사항 (사용자 입력 + Load Balancer 자동 생성) ----------
  const endpoint = (text, fs, side) => {
    const v = str(text);
    const kindP = N + (side === 'src' ? 'srcKind' : 'dstKind');
    const startP = N + (side === 'src' ? 'srcStart' : 'dstStart'), endP = N + (side === 'src' ? 'srcEnd' : 'dstEnd');
    if (!v) { add(fs, N + 'dangling', literal(`${side === 'src' ? 'flowFrom' : 'flowTo'}=(비어 있음)`)); return v; }
    if (/^(internet|인터넷|0\.0\.0\.0\/0)$/i.test(v)) { add(fs, kindP, literal('INTERNET')); add(fs, startP, intLit(0)); add(fs, endP, intLit(MAX_IP)); return '인터넷'; }
    if (/^\d/.test(v)) {
      const c = parseCIDR(v.includes('/') ? v : v + '/32');
      if (!c.valid) { add(fs, N + 'dangling', literal(`${side}=${v} (${c.error})`)); return v; }
      add(fs, kindP, literal(c.inPrivate ? 'ONPREM' : 'INTERNET')); add(fs, startP, intLit(c.start)); add(fs, endP, intLit(c.end));
      return c.text + (c.inPrivate ? ' (온프레미스)' : ' (외부)');
    }
    const e = refAny(v);
    if (!e) { add(fs, N + 'dangling', literal(`${side === 'src' ? 'flowFrom' : 'flowTo'}=${v}`)); return v; }
    add(fs, kindP, literal('RESOURCE'));
    add(fs, N + (side === 'src' ? 'flowFrom' : 'flowTo'), e.iri);
    const range = e.kind === 'servers' ? serverRange.get(v) : e.kind === 'cloudDbs' ? dbRange.get(v) : e.kind === 'loadBalancers' ? lbInfo.get(v)?.range : null;
    if (range) { add(fs, startP, intLit(range[0])); add(fs, endP, intLit(range[1])); }
    return e.name;
  };
  const addFlow = (fs, f, auto, labelOverride) => {
    add(fs, T, N + 'CommunicationRequirement');
    const proto = str(f.protocol).toUpperCase() || 'TCP';
    add(fs, N + 'protocol', literal(proto));
    if (proto !== 'ICMP' && str(f.port)) add(fs, N + 'port', intLit(Number(f.port)));
    const a = endpoint(f.from, fs, 'src'), b = endpoint(f.to, fs, 'dst');
    const txt = `${a} → ${b} ${proto}${proto !== 'ICMP' && str(f.port) ? ' ' + str(f.port) : ''}`;
    add(fs, N + 'endpointText', literal(txt));
    add(fs, R + 'label', literal(labelOverride || str(f.name) || txt));
    add(fs, N + 'autoCreated', boolLit(auto));
  };
  list('flows').forEach((f, i) => {
    const id = str(f.id) || `flows-${i + 1}`; const fs = iriOf(id);
    add(fs, N + 'resourceId', literal(id));
    addFlow(fs, f, false);
  });
  for (const [lid, lb] of lbInfo) {
    const port = str(lb.data.targetPort) || str(lb.data.listenerPort);
    lb.targets.forEach(t => addFlow(`${lb.s}__flow_${t.replace(/[^A-Za-z0-9_\-]/g, '_')}`, { from: lid, to: t, protocol: 'TCP', port }, true, `${lb.name} → ${index.get(t).name} (Target Group, 자동)`));
    if (lb.network === 'PUBLIC' && str(lb.data.listenerPort)) addFlow(`${lb.s}__flow_internet`, { from: 'internet', to: lid, protocol: 'TCP', port: lb.data.listenerPort }, true, `인터넷 → ${lb.name} (리스너, 자동)`);
  }

  return { graph: g, issues, index };
}
