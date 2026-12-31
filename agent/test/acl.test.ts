import test from "node:test";
import assert from "node:assert/strict";
import { resolveAccessControlProtection } from "../src/ios/lib/acl.ts";

test("uses the protection class from the access control description", () => {
  assert.equal(
    resolveAccessControlProtection("<SecAccessControlRef: aku;dacl(true)>", "dk"),
    "aku",
  );
});

test("uses the protection class when the acl has no constraints", () => {
  assert.equal(
    resolveAccessControlProtection("<SecAccessControlRef: cku>", "dk"),
    "cku",
  );
});

test("handles spaces after the prefix", () => {
  assert.equal(
    resolveAccessControlProtection("<SecAccessControlRef: akpu;osgn(true)>", "dk"),
    "akpu",
  );
});

test("falls back to the accessibility attribute without a parsable acl", () => {
  assert.equal(resolveAccessControlProtection("", "ck"), "ck");
  assert.equal(resolveAccessControlProtection("0x0", "dku"), "dku");
});

test("returns an empty string when neither source has a protection class", () => {
  assert.equal(resolveAccessControlProtection("", ""), "");
  assert.equal(resolveAccessControlProtection(undefined, undefined), "");
});
