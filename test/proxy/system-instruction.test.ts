import { describe, it, expect } from "vitest";
import { buildPIISystemInstruction } from "../../src/proxy/system-instruction.js";

describe("the PII system instruction", () => {
  // A model that thinks only tool calls are rehydrated answers "the value is
  // masked" when asked for one it holds as a placeholder, though its reader
  // would have seen the real value.
  it("says that replies are rehydrated too", () => {
    const instruction = buildPIISystemInstruction();
    expect(instruction).toContain("and in your replies before anyone reads them");
    expect(instruction).toContain("when you are asked for a value that appears here as a placeholder, or refer to one, write that placeholder");
  });

  // Told to write placeholders instead of saying a value is missing, a model
  // asked for a value nobody gave could answer with another one's.
  it("never lets one placeholder stand for another value", () => {
    expect(buildPIISystemInstruction()).toContain("never write a placeholder for a value other than the one it stands for");
  });

  it("says nothing of replies where they are not rehydrated", () => {
    const instruction = buildPIISystemInstruction(undefined, [], { repliesRehydrated: false });
    expect(instruction).not.toContain("replies");
    expect(instruction).toContain("before any command is executed locally");
    const withCredential = buildPIISystemInstruction(undefined, [{ name: "github", hasUsername: false }], { repliesRehydrated: false });
    expect(withCredential).not.toContain("Unlike other placeholders");
  });

  it("keeps a credential's placeholders out of what replies restore", () => {
    const instruction = buildPIISystemInstruction(undefined, [{ name: "github", hasUsername: false }]);
    expect(instruction).toContain("Unlike other placeholders, their real values are filled in only inside tool calls");
  });

  // A model that takes a placeholder's gender for a fact writes "Frau" to a
  // man whose first name is usually a woman's.
  it("explains gender and scope only where placeholders carry them", () => {
    expect(buildPIISystemInstruction()).not.toContain("gender");
    const instruction = buildPIISystemInstruction(undefined, [], { semantic: true });
    expect(instruction).toContain("a guess from the name, for grammar only");
    expect(instruction).toContain("Copy a placeholder whole, its attributes in the same order.");
  });
});
