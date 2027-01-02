import { NextResponse, type NextRequest } from "next/server";

import { isAllowedOrigin, isLocalHost, normalizeOrigin } from "@/lib/origins";

const isProd = process.env.NODE_ENV === "production";

const privateExtension =
  /\.(?:bak|sql|dump|zip|map|log|pem|key|pfx|p12|sqlite3?|bundle|old|orig)(?:$|\/)/i;
const debugPath = /^\/(?:api\/)?(?:debug|_debug|__debug__|__debugger__|phpinfo\.php)(?:$|\/)/i;
const sensitiveReferrerPath = /^\/(?:invite\/|api\/auth(?:\/|$)|sign-in(?:\/|$)|sign-up(?:\/|$))/i;
const noStorePath = /^\/(?:api\/|w\/|onboarding(?:\/|$)|invite\/|sign-in(?:\/|$)|sign-up(?:\/|$))/i;

function isPrivatePath(pathname: string): boolean {
  let path: string;
  try {
    path = decodeURIComponent(pathname).replaceAll("\\", "/");
  } catch {
    return true;
  }

  // Only the root discovery directory is public. Hidden files inside it are not.
  const hidden = path
    .split("/")
    .some((part, index) => part.startsWith(".") && !(index === 1 && part === ".well-known"));
  return hidden || privateExtension.test(path) || debugPath.test(path);
}

// next.config.ts sets upgrade-insecure-requests on the enforced production policy.
// Browsers ignore it and report an error in a report-only policy.
function buildStrictReportOnlyCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "manifest-src 'self'",
    "worker-src 'self' blob:",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
    "require-trusted-types-for 'script'",
  ].join("; ");
}

function applyDynamicSecurityHeaders(
  request: NextRequest,
  response: NextResponse,
  options?: { skipReportOnlyCsp?: boolean },
): NextResponse {
  const pathname = request.nextUrl.pathname;
  const host = request.headers.get("x-forwarded-host") ?? request.headers.get("host");
  const isLocal = isLocalHost(host);

  // Header #1: HSTS in production HTTPS ONLY — strictly never on localhost/127.0.0.1.
  if (isProd && !isLocal) {
    response.headers.set(
      "Strict-Transport-Security",
      "max-age=63072000; includeSubDomains; preload",
    );
  }

  // Header #2 (Report-Only): Nonce + strict-dynamic + Trusted Types (zero unsafe-inline/unsafe-eval).
  if (!options?.skipReportOnlyCsp && !pathname.startsWith("/.well-known/")) {
    const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
    response.headers.set("Content-Security-Policy-Report-Only", buildStrictReportOnlyCsp(nonce));
  }

  // Header #5: no-referrer on invitation tokens and auth/reset surfaces.
  if (sensitiveReferrerPath.test(pathname)) {
    response.headers.set("Referrer-Policy", "no-referrer");
  }

  // Header #10: strict no-store on APIs, authenticated workspace routes, and auth flows.
  if (noStorePath.test(pathname)) {
    response.headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
    response.headers.set("Pragma", "no-cache");
  }

  return response;
}

export function proxy(request: NextRequest) {
  const pathname = request.nextUrl.pathname;

  if (isPrivatePath(pathname)) {
    return new NextResponse(null, {
      status: 404,
      headers: {
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-XSS-Protection": "0",
      },
    });
  }

  // Strict CORS allow-list guard on all /api/* routes (never wildcard *).
  if (pathname.startsWith("/api/")) {
    const originHeader = request.headers.get("origin");
    const requestOrigin = request.nextUrl.origin;

    if (originHeader && !isAllowedOrigin(originHeader, requestOrigin)) {
      return applyDynamicSecurityHeaders(
        request,
        NextResponse.json(
          { error: "Cross-origin API request rejected." },
          {
            status: 403,
            headers: {
              "Cache-Control": "no-store, no-cache, must-revalidate, private",
              Vary: "Origin",
            },
          },
        ),
        { skipReportOnlyCsp: true },
      );
    }

    const normalizedOrigin = normalizeOrigin(originHeader);
    if (request.method === "OPTIONS") {
      const preflight = new NextResponse(null, { status: 204 });
      if (normalizedOrigin) {
        preflight.headers.set("Access-Control-Allow-Origin", normalizedOrigin);
        preflight.headers.set("Access-Control-Allow-Credentials", "true");
        preflight.headers.set(
          "Access-Control-Allow-Methods",
          "GET, POST, PUT, PATCH, DELETE, OPTIONS",
        );
        preflight.headers.set(
          "Access-Control-Allow-Headers",
          "Content-Type, Authorization, X-CSRF-Token",
        );
        preflight.headers.set("Access-Control-Max-Age", "600");
      }
      preflight.headers.set("Vary", "Origin");
      return applyDynamicSecurityHeaders(request, preflight, { skipReportOnlyCsp: true });
    }

    const apiResponse = NextResponse.next();
    if (normalizedOrigin) {
      apiResponse.headers.set("Access-Control-Allow-Origin", normalizedOrigin);
      apiResponse.headers.set("Access-Control-Allow-Credentials", "true");
    }
    apiResponse.headers.append("Vary", "Origin");
    return applyDynamicSecurityHeaders(request, apiResponse, { skipReportOnlyCsp: true });
  }

  return applyDynamicSecurityHeaders(request, NextResponse.next());
}

// Skip compiled asset requests. Production source maps are disabled at build time.
export const config = {
  matcher: ["/((?!_next/static/|_next/image).*)", "/_next/static/:path*.map"],
};
