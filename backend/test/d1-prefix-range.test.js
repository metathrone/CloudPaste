import assert from "node:assert/strict";
import test from "node:test";

import { computePathPrefixRange } from "../src/storage/fs/search/FsSearchIndexStore.js";
import { hasSensitiveUpstreamHeaders } from "../src/security/helpers/proxyAccess.js";

test("computePathPrefixRange matches descendants without LIKE wildcards", () => {
  const root = computePathPrefixRange("/");
  assert.equal(root.lower, "/");
  assert.equal(root.upper, "0");
  assert.ok("/a/b".localeCompare(root.lower) >= 0 || "/a/b" >= root.lower);
  assert.ok("/a/b" >= root.lower && "/a/b" < root.upper);

  const deep = computePathPrefixRange("/r2/目录A/目录B/目录C/100%_测试");
  assert.equal(deep.lower, "/r2/目录A/目录B/目录C/100%_测试/");
  assert.equal(deep.upper, "/r2/目录A/目录B/目录C/100%_测试0");

  const inSub = "/r2/目录A/目录B/目录C/100%_测试/文件.mp4";
  const sibling = "/r2/目录A/目录B/目录C/100%_测试2/文件.mp4";
  const dash = "/r2/目录A/目录B/目录C/100%_测试-bak/文件.mp4";
  assert.ok(inSub >= deep.lower && inSub < deep.upper);
  assert.ok(!(sibling >= deep.lower && sibling < deep.upper));
  assert.ok(!(dash >= deep.lower && dash < deep.upper));
});

test("hasSensitiveUpstreamHeaders detects credential headers case-insensitively", () => {
  assert.equal(hasSensitiveUpstreamHeaders({ Authorization: ["Basic abc"] }), true);
  assert.equal(hasSensitiveUpstreamHeaders({ cookie: ["sid=1"] }), true);
  assert.equal(hasSensitiveUpstreamHeaders({ "X-Amz-Security-Token": ["tok"] }), true);
  assert.equal(hasSensitiveUpstreamHeaders({ "Content-Type": ["application/octet-stream"] }), false);
  assert.equal(hasSensitiveUpstreamHeaders({}), false);
  assert.equal(hasSensitiveUpstreamHeaders(null), false);
});
