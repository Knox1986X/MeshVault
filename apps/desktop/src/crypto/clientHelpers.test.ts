import { describe, expect, it } from "vitest";
import {
  decodeBase32,
  estimateEntropyBits,
  formatBytes,
  generateSecurePassword,
  generateTotpFromBytes,
} from "./clientHelpers";

describe("MeshVault crypto helpers", () => {
  it("matches RFC 6238 SHA-1 vector at t=59", async () => {
    const secret = new TextEncoder().encode("12345678901234567890");
    const res = await generateTotpFromBytes(secret, 59, 30, 8);
    expect(res.code).toBe("94287082");
    expect(res.remaining).toBe(1);
  });

  it("decodes standard Base32 TOTP secret", () => {
    const raw = decodeBase32("JBSWY3DPEHPK3PXP");
    expect(Array.from(raw)).toEqual([72, 101, 108, 108, 111, 33, 222, 173, 190, 239]);
  });

  it("generates unbiased random passwords at exact requested length", () => {
    const pw = generateSecurePassword(28, true);
    expect(pw.length).toBe(28);
    expect(estimateEntropyBits(pw)).toBeGreaterThan(110);
  });

  it("penalizes sequential/common password patterns", () => {
    expect(estimateEntropyBits("password1234")).toBeLessThan(40);
    expect(estimateEntropyBits("K9#mP!vR8xLq2@zW7nB")).toBeGreaterThan(95);
  });

  it("formats byte sizes cleanly", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1_048_576)).toBe("1.0 MiB");
  });
});
