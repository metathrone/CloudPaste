import { ValidationError } from "../../http/errors.js";

const BLOCKED_EXACT_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
]);

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
];

const ALLOWED_PORTS = new Set(["", "80", "443"]);

/**
 * 判断 IPv4（四个 0-255 整数）是否属于不可对公网代理的目标地址段
 */
function isBlockedIPv4Octets(a, b, c, d) {
  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast (224/4) & reserved (240/4) & broadcast
  void d;
  return false;
}

/**
 * 严格解析 IPv6 地址为 8 个 16 位整数；非法返回 null
 */
function parseIPv6(rawHost) {
  let host = rawHost;
  // 处理末尾嵌入的 IPv4（如 ::ffff:127.0.0.1）
  const lastColon = host.lastIndexOf(":");
  if (lastColon !== -1 && host.includes(".")) {
    const ipv4Part = host.slice(lastColon + 1);
    const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ipv4Part);
    if (!ipv4Match) return null;
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = host.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];

  const groups =
    halves.length === 2
      ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
      : left;

  if (groups.length !== 8) return null;

  const nums = [];
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

function isBlockedIPv6(groups) {
  // :: (unspecified) and ::1 (loopback)
  const first7Zero = groups.slice(0, 7).every((x) => x === 0);
  if (first7Zero && (groups[7] === 0 || groups[7] === 1)) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (
    groups[0] === 0 && groups[1] === 0 && groups[2] === 0 &&
    groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff
  ) {
    const a = (groups[6] >> 8) & 0xff;
    const b = groups[6] & 0xff;
    const c = (groups[7] >> 8) & 0xff;
    const d = groups[7] & 0xff;
    return isBlockedIPv4Octets(a, b, c, d);
  }

  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    groups[0] === 0x0064 && groups[1] === 0xff9b &&
    groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0
  ) {
    return true;
  }

  // 100::/64 (discard-only)
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) {
    return true;
  }

  // 2001:db8::/32 (documentation)
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  // fc00::/7 (unique local)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;

  // fe80::/10 (link-local)
  if ((groups[0] & 0xffc0) === 0xfe80) return true;

  // ff00::/8 (multicast)
  if ((groups[0] & 0xff00) === 0xff00) return true;

  return false;
}

/**
 * 校验外部代理/探测 URL，阻止 SSRF 访问环回、内网、链路本地、云元数据等地址
 * @param {string} rawUrl
 * @returns {URL}
 */
export function assertSafeExternalUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ValidationError("无效的 URL 格式");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ValidationError("仅支持 HTTP/HTTPS URL");
  }

  if (parsed.username || parsed.password) {
    throw new ValidationError("不允许在 URL 中携带认证信息");
  }

  if (!ALLOWED_PORTS.has(parsed.port)) {
    throw new ValidationError("仅允许访问标准 HTTP/HTTPS 端口");
  }

  let host = parsed.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  while (host.endsWith(".")) {
    host = host.slice(0, -1);
  }

  if (!host) {
    throw new ValidationError("无效的目标主机名");
  }

  if (BLOCKED_EXACT_HOSTS.has(host) || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new ValidationError("不允许访问内网或本地地址");
  }

  // IPv6 字面量检测
  if (host.includes(":")) {
    const groups = parseIPv6(host);
    if (!groups || isBlockedIPv6(groups)) {
      throw new ValidationError("不允许访问内网、环回或保留 IPv6 地址");
    }
    return parsed;
  }

  // 标准点分十进制 IPv4 检测
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => n > 255) || isBlockedIPv4Octets(octets[0], octets[1], octets[2], octets[3])) {
      throw new ValidationError("不允许访问内网、环回或保留 IPv4 地址");
    }
    return parsed;
  }

  // 拒绝混淆的数字 IPv4（十进制整数 / 十六进制 / 省略段，如 2130706433, 0x7f000001, 127.1）
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host) || /^(\d+|0x[0-9a-f]+)(\.(\d+|0x[0-9a-f]+)){1,3}$/i.test(host)) {
    throw new ValidationError("不允许使用混淆的 IP 地址格式");
  }

  return parsed;
}

/**
 * 带 SSRF 防护与逐跳重定向校验的 fetch
 * @param {string} rawUrl
 * @param {RequestInit} [init]
 * @param {number} [maxRedirects]
 * @returns {Promise<Response>}
 */
export async function safeFetch(rawUrl, init = {}, maxRedirects = 5) {
  let currentUrl = assertSafeExternalUrl(rawUrl).toString();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const response = await fetch(currentUrl, {
      ...init,
      redirect: "manual",
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) {
        return response;
      }
      if (hop === maxRedirects) {
        throw new ValidationError("重定向次数过多");
      }
      const nextUrl = new URL(location, currentUrl).toString();
      currentUrl = assertSafeExternalUrl(nextUrl).toString();
      continue;
    }

    return response;
  }

  throw new ValidationError("重定向次数过多");
}
