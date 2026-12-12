/**
 * Remote-address masking for the admin audit table (`BNB_ADMIN_AUDIT_IP_MODE`).
 *
 * `full` keeps the address as seen. `masked` keeps only the network prefix: /24 for IPv4 and /48 for IPv6.
 * IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is masked as IPv4. Anything that does not parse is stored as an empty string,
 * so an unexpected address format never leaks through the masked mode.
 */
export type AdminAuditIpMode = "full" | "masked";

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV4_MAPPED_RE = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i;

function maskIpv4(ip: string): string | null {
  const m = IPV4_RE.exec(ip);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((n) => n > 255)) return null;
  return `${octets[0]}.${octets[1]}.${octets[2]}.0`;
}

/** Expands an IPv6 textual address into eight 16-bit groups, or returns null when it is malformed. */
function expandIpv6(input: string): number[] | null {
  let text = input;
  const embedded = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(text);
  if (embedded) {
    const parts = embedded[2]!.split(".").map(Number);
    if (parts.some((n) => n > 255)) return null;
    text = `${embedded[1]}${((parts[0]! << 8) | parts[1]!).toString(16)}:${((parts[2]! << 8) | parts[3]!).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null; // "::" must stand for at least one zero group
    groups = [...head, ...new Array<string>(fill).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  const values = groups.map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? Number.parseInt(g, 16) : Number.NaN));
  return values.some((v) => Number.isNaN(v)) ? null : values;
}

export function maskRemoteIpForAudit(ip: string, mode: AdminAuditIpMode): string {
  if (mode === "full" || ip === "") return ip;
  const mapped = IPV4_MAPPED_RE.exec(ip);
  if (mapped) {
    const v4 = maskIpv4(mapped[1]!);
    return v4 === null ? "" : `::ffff:${v4}`;
  }
  const v4 = maskIpv4(ip);
  if (v4 !== null) return v4;
  if (!ip.includes(":")) return "";
  const groups = expandIpv6(ip);
  if (groups === null) return "";
  return `${groups[0]!.toString(16)}:${groups[1]!.toString(16)}:${groups[2]!.toString(16)}::`;
}
