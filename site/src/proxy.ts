// The site's own edge: a per-request nonce CSP, the security headers and a trailing-slash 301,
// as aricummings.com's perimeter-web does. In that stack the API's edge forwards this site's
// origin here with `x-site-surface: enclave`; a request marked for another surface, or for a
// staff path, is a 404 here too, in case the two edges ever disagree.

import { NextResponse, type NextRequest } from "next/server";
import { contentSecurityPolicy, createNonce } from "@/lib/csp";

const STAFF_PREFIXES = ["/admin", "/api/admin", "/api/auth"];

function secure(res: NextResponse, nonce: string, dev: boolean): NextResponse {
  res.headers.set("content-security-policy", contentSecurityPolicy(nonce, dev));
  res.headers.set("x-content-type-options", "nosniff");
  res.headers.set("referrer-policy", "strict-origin-when-cross-origin");
  return res;
}

export default function proxy(req: NextRequest): NextResponse {
  const { pathname, search } = req.nextUrl;
  const nonce = createNonce();
  const dev = process.env.NODE_ENV !== "production";
  const refused = () => secure(new NextResponse("Not found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } }), nonce, dev);

  if (STAFF_PREFIXES.some((p) => pathname === p || pathname.startsWith(`${p}/`))) return refused();
  // No header at all (local dev, no edge in front) behaves like the site's own surface.
  const surface = req.headers.get("x-site-surface")?.toLowerCase();
  if (surface !== undefined && surface !== "enclave" && surface !== "combined") return refused();

  if (pathname !== "/" && pathname.endsWith("/")) {
    return secure(NextResponse.redirect(new URL(`${pathname.slice(0, -1)}${search}`, req.url), 301), nonce, dev);
  }

  const requestHeaders = new Headers(req.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("content-security-policy", contentSecurityPolicy(nonce, dev));
  return secure(NextResponse.next({ request: { headers: requestHeaders } }), nonce, dev);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|healthz|robots.txt|sitemap.xml|favicon.ico|icon.svg).*)"],
};
