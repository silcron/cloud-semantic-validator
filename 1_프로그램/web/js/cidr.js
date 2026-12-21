// =====================================================================
// cidr.js - IPv4 / CIDR 계산
// =====================================================================
export function parseIPv4(str) {
  const s = String(str ?? '').trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return { ok: false, error: `'${s}'는 IPv4 주소 형식(a.b.c.d)이 아닙니다` };
  const parts = m.slice(1).map(Number);
  if (parts.some(p => p > 255)) return { ok: false, error: `'${s}'의 각 자리는 0~255여야 합니다` };
  const num = ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
  return { ok: true, num, text: parts.join('.') };
}
export function numToIp(n) {
  return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
}

const PRIVATE_RANGES = [
  { cidr: '10.0.0.0/8', start: 167772160, end: 184549375 },
  { cidr: '172.16.0.0/12', start: 2886729728, end: 2887778303 },
  { cidr: '192.168.0.0/16', start: 3232235520, end: 3232301055 },
];
export { PRIVATE_RANGES };

export function parseCIDR(str) {
  const s = String(str ?? '').trim();
  if (!s) return { valid: false, error: 'CIDR가 비어 있습니다', empty: true };
  const m = /^([^/]+)\/(\d{1,2})$/.exec(s);
  if (!m) return { valid: false, error: `'${s}'는 CIDR 형식(예: 10.0.1.0/24)이 아닙니다` };
  const ip = parseIPv4(m[1]);
  if (!ip.ok) return { valid: false, error: ip.error };
  const prefix = Number(m[2]);
  if (prefix > 32) return { valid: false, error: `넷마스크 /${prefix}는 0~32 범위가 아닙니다` };
  const size = 2 ** (32 - prefix);
  const start = Math.floor(ip.num / size) * size;
  if (start !== ip.num) return { valid: false, error: `${s}는 네트워크 주소와 맞지 않습니다. /${prefix}의 네트워크 주소는 ${numToIp(start)}/${prefix}입니다`, suggestion: `${numToIp(start)}/${prefix}` };
  const end = start + size - 1;
  const inPrivate = PRIVATE_RANGES.some(r => start >= r.start && end <= r.end);
  return { valid: true, text: `${numToIp(start)}/${prefix}`, start, end, prefix, size, inPrivate };
}

// NCP Subnet 사용 가능 IP 수: 전체 - (네트워크 1 + 브로드캐스트 1 + 관리용 5)
//   공식 문서의 예: /24 249개, /25 121개, /26 57개
export const usableIps = prefix => Math.max(0, 2 ** (32 - prefix) - 7);

export function overlaps(a, b) { return a.start <= b.end && b.start <= a.end; }
export function contains(outer, inner) { return inner.start >= outer.start && inner.end <= outer.end; }
