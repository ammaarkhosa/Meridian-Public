import assert from "node:assert/strict";
import test from "node:test";
import { NextRequest } from "next/server";

import nextConfig from "../next.config";
import { isAllowedOrigin, isLocalHost } from "../src/lib/origins";
import { proxy } from "../src/proxy";
import { toActionError } from "../src/server/lib/action-result";
import { AppError } from "../src/server/lib/errors";

test("Strict CORS allow-list rejects cross-origin API calls and never returns wildcard *", () => {
  const blocked = proxy(
    new NextRequest("https://meridian.example/api/search?q=ops", {
      headers: { origin: "https://evil.attacker.example" },
    }),
  );
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get("access-control-allow-origin"), null);

  const preflight = proxy(
    new NextRequest("https://meridian.example/api/search", {
      method: "OPTIONS",
      headers: { origin: "https://meridian.example" },
    }),
  );
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), "https://meridian.example");
  assert.equal(preflight.headers.get("access-control-allow-credentials"), "true");
  assert.notEqual(preflight.headers.get("access-control-allow-origin"), "*");
});

test("Localhost detection prevents HSTS pinning on local hosts", () => {
  for (const local of [
    "localhost",
    "localhost:3000",
    "127.0.0.1:3015",
    "[::1]:3000",
    "app.localhost",
  ]) {
    assert.equal(isLocalHost(local), true, local);
  }
  for (const remote of ["meridian.example", "app.meridian.example:443"]) {
    assert.equal(isLocalHost(remote), false, remote);
  }
  assert.equal(isAllowedOrigin("https://evil.example", "https://meridian.example"), false);
  assert.equal(isAllowedOrigin("https://meridian.example", "https://meridian.example"), true);
});

test("Report-Only nonce CSP rotates per request and excludes unsafe-inline/unsafe-eval", () => {
  const res1 = proxy(new NextRequest("https://meridian.example/"));
  const res2 = proxy(new NextRequest("https://meridian.example/"));
  const ro1 = res1.headers.get("content-security-policy-report-only") ?? "";
  const ro2 = res2.headers.get("content-security-policy-report-only") ?? "";

  assert.ok(ro1.startsWith("default-src 'none'"));
  assert.ok(ro1.includes("'strict-dynamic'"));
  assert.ok(ro1.includes("require-trusted-types-for 'script'"));
  assert.equal(ro1.includes("unsafe-inline"), false);
  assert.equal(ro1.includes("unsafe-eval"), false);
  assert.notEqual(ro1, ro2);
});

test("HTTPS upgrades belong only to the enforced production policy", async () => {
  const response = proxy(
    new NextRequest("https://meridian.example/sign-in", { headers: { host: "meridian.example" } }),
  );
  const reportOnly = response.headers.get("content-security-policy-report-only");
  assert.ok(reportOnly);
  assert.doesNotMatch(reportOnly, /upgrade-insecure-requests/);

  const root = (await nextConfig.headers!()).find((rule) => rule.source === "/(.*)");
  const enforced = root?.headers.find((header) => header.key === "Content-Security-Policy");
  assert.ok(enforced);
  assert.equal(
    enforced.value.includes("upgrade-insecure-requests"),
    process.env.VERCEL_ENV === "production",
  );
});

test("Sensitive routes enforce no-referrer and strict private no-store caching", () => {
  for (const path of ["/invite/abc", "/sign-in", "/sign-up", "/api/auth/get-session"]) {
    const res = proxy(new NextRequest("https://meridian.example" + path));
    assert.equal(res.headers.get("referrer-policy"), "no-referrer", path);
    const cc = res.headers.get("cache-control") ?? "";
    assert.ok(cc.includes("no-store") && cc.includes("private"), path);
  }
});

test("Static Next.js security headers cover all baseline policies and disable X-Powered-By", async () => {
  assert.equal(nextConfig.poweredByHeader, false);
  const rules = await nextConfig.headers!();
  const rootRule = rules.find((r) => r.source === "/(.*)");
  assert.ok(rootRule);
  const map = new Map(rootRule.headers.map((h) => [h.key, h.value]));

  assert.ok(map.get("Content-Security-Policy")?.startsWith("default-src 'none'"));
  assert.equal(map.get("X-Frame-Options"), "DENY");
  assert.equal(map.get("X-Content-Type-Options"), "nosniff");
  assert.equal(map.get("Referrer-Policy"), "strict-origin-when-cross-origin");
  assert.equal(map.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(map.get("Cross-Origin-Resource-Policy"), "same-site");
  assert.equal(map.get("X-XSS-Protection"), "0");
  assert.ok(map.get("Permissions-Policy")?.includes("payment=()"));
  assert.equal(map.has("Strict-Transport-Security"), false);

  const assetLinks = rules.find((r) => r.source === "/.well-known/assetlinks.json");
  assert.ok(
    assetLinks?.headers.some(
      (h) => h.key === "Cross-Origin-Resource-Policy" && h.value === "cross-origin",
    ),
  );
});

test("Action error sanitizer masks raw internal errors while preserving safe AppErrors and redirects", () => {
  const internal = toActionError(
    new Error('relation "tasks" does not exist at postgres://secret@host'),
  );
  assert.equal(internal.ok, false);
  assert.equal(internal.error.code, "INTERNAL");
  assert.equal(internal.error.message.includes("postgres://"), false);

  const appErr = toActionError(new AppError("FORBIDDEN", "Workspace access denied."));
  assert.equal(appErr.ok, false);
  assert.equal(appErr.error.code, "FORBIDDEN");
  assert.equal(appErr.error.message, "Workspace access denied.");

  const redirectErr = Object.assign(new Error("NEXT_REDIRECT"), {
    digest: "NEXT_REDIRECT;replace;/onboarding;307;",
  });
  assert.throws(() => toActionError(redirectErr), /NEXT_REDIRECT/);
});
