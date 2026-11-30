/**
 * Receipt intake: the receipt signature must be spec §5.1 Base64 (RFC 4648
 * standard alphabet, required padding, only TAB/LF/CR/SPACE stripped).
 * Node's Base64 decoder alone accepts Base64url, missing padding and skipped
 * characters. Unit-level conformance on ordinary strings plus a genuine
 * signature as the positive control.
 */
import { describe, it, expect } from "vitest";

import { generateKeypair, isStandardPaddedBase64, sign, verify } from "../src/crypto.js";

describe("isStandardPaddedBase64", () => {
  it.each(["QUJD", "QUI=", "QQ==", "QUJD\nRA==", " QUJD\r\n\tRA== "])("accepts %j", (v) => {
    expect(isStandardPaddedBase64(v)).toBe(true);
  });

  it.each([
    "", " \n", "QQ", "QUI", "QQ=", "QUJD=", "QUJD==", "QQ===", "Q===", "QU=D",
    "QUJ-", "QUJ_", "QUJD\vRA==", "QUJD\fRA==", "QUJD RA==", "QUJD　RA==",
    "QUJD.RA==",
  ])("rejects %j", (v) => {
    expect(isStandardPaddedBase64(v)).toBe(false);
  });

  it("accepts a genuine Ed25519 signature", () => {
    const { privateKey, publicKey } = generateKeypair();
    const data = Buffer.from("ordinary receipt bytes", "utf-8");
    const sig = sign(data, privateKey);
    expect(isStandardPaddedBase64(sig)).toBe(true);
    expect(verify(data, sig, publicKey)).toBe(true);
  });
});
