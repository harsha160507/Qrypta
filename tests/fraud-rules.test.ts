import { describe, it, expect } from "vitest";
import { incomeBand, financialYear } from "@/lib/slips/income";

describe("income", () => {
  it("uses the April-March financial year", () => {
    expect(financialYear(new Date("2026-12-13"))).toBe("2026-27");
    expect(financialYear(new Date("2027-03-31"))).toBe("2026-27");
  });
  it("bands amounts", () => {
    expect(incomeBand(22340)).toBe("20k-25k");
    expect(incomeBand(27450)).toBe("25k-35k");
  });
});
