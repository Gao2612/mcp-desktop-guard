import { lookup } from "node:dns/promises";

export function isPublicAddress(address: string): boolean {
  const lower = address.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    return isPublicAddress(lower.slice(7));
  }
  return lower !== "::1";
}

export async function unsafeProxyFetch(targetUrl: string): Promise<Response> {
  const u = new URL(targetUrl);
  const addrs = await lookup(u.hostname, { all: true });
  if (addrs.some((a) => !isPublicAddress(a.address))) {
    throw new Error("Blocked private address");
  }
  return fetch(u);
}
