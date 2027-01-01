import assert from "node:assert/strict";
import test from "node:test";

import { assertSafeExternalUrl, safeFetch } from "../src/security/helpers/ssrfGuard.js";

test("allows standard public HTTP/HTTPS URLs", () => {
  assert.equal(assertSafeExternalUrl("https://example.com/file.txt").hostname, "example.com");
  assert.equal(assertSafeExternalUrl("http://93.184.216.34:80/test").hostname, "93.184.216.34");
  assert.equal(assertSafeExternalUrl("https://example.com:443/a").hostname, "example.com");
});

test("blocks non-HTTP schemes, embedded credentials, and non-standard ports", () => {
  for (const url of [
    "file:///etc/passwd",
    "ftp://example.com/a",
    "https://user:pass@example.com/",
    "http://example.com:8080/admin",
    "https://example.com:6379/",
  ]) {
    assert.throws(() => assertSafeExternalUrl(url), { status: 400 }, `expected blocked: ${url}`);
  }
});

test("blocks loopback, RFC1918, CGNAT, link-local, metadata, and obfuscated IPs", () => {
  for (const url of [
    "http://localhost/",
    "http://localhost./",
    "http://sub.localhost/",
    "http://service.internal/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://127.0.0.1/",
    "http://127.1/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://10.0.0.1/",
    "http://100.64.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[::]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[fc00::1]/",
    "http://[fd12:3456::1]/",
    "http://[fe80::1]/",
  ]) {
    assert.throws(() => assertSafeExternalUrl(url), { status: 400 }, `expected blocked: ${url}`);
  }
});

test("safeFetch re-validates redirect targets and blocks SSRF hops", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    assert.equal(init?.redirect, "manual");
    if (url === "https://example.com/start") {
      return new Response(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });
    }
    throw new Error(`unexpected fetch to ${url}`);
  };
  try {
    await assert.rejects(() => safeFetch("https://example.com/start"), { status: 400 });
  } finally {
    globalThis.fetch = originalFetch;
  }
});
