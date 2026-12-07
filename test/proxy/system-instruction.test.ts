import { describe, it, expect } from "vitest";
import { buildPIISystemInstruction } from "../../src/proxy/system-instruction.js";

describe("the PII system instruction", () => {
  // A model that thinks only tool calls are rehydrated answers "the value is
  // masked" when asked for one it holds as a placeholder, though its reader
  // would have seen the real value.
  it("says that replies are rehydrated too", () => {
    const instruction = buildPIISystemInstruction();
    expect(instruction).toContain("and in your replies before anyone reads them");
    expect(instruction).toContain("never say that it is masked, hidden or unavailable");
  });

  it("keeps a credential's placeholders out of what replies restore", () => {
    const instruction = buildPIISystemInstruction(undefined, [{ name: "github", hasUsername: false }]);
    expect(instruction).toContain("Unlike other placeholders, their real values are filled in only inside tool calls");
  });
});
