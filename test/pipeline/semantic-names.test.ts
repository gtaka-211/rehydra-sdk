import { describe, it, expect } from "vitest";
import { parseNameDictContent } from "../../src/pipeline/semantic-data-loader.js";
import { inferGender } from "../../src/pipeline/semantic-enricher.js";

/** A nam_dict.txt line: gender code, name, and frequencies by country column (0 = Great Britain, 12 = Germany). */
function line(code: string, name: string, frequencies: Record<number, string>): string {
  const columns = Array.from({ length: 55 }, (_, i) => frequencies[i] ?? " ").join("");
  return `${code.padEnd(3)}${name.padEnd(26)} ${columns}$`;
}

const GB = 0, US = 2, IT = 3, NL = 10, DE = 12, AT = 13, CH = 14;

describe("the name dictionary", () => {
  // nam_dict lists a name's female lines before its male ones; the first
  // line won, so Jan, Kai and Luca were women.
  it("gives a name the gender it has in Germany, Austria and Switzerland", () => {
    const names = parseNameDictContent(
      [
        "# comment",
        line("F", "Jan", { [GB]: "1" }),
        line("?F", "Jan", { [US]: "4" }),
        line("M", "Jan", { [NL]: "A", [DE]: "6", [AT]: "4", [CH]: "5" }),
        line("F", "Andrea", { [DE]: "7", [AT]: "6" }),
        line("M", "Andrea", { [IT]: "9" }),
      ].join("\n"),
    );
    expect(names.get("jan")).toEqual({ gender: "male", localeOverrides: { gb: "female", us: "female" } });
    expect(names.get("andrea")).toEqual({ gender: "female", localeOverrides: { it: "male" } });
  });

  it("says neutral where neither gender clearly wins or the name is unisex", () => {
    const names = parseNameDictContent(
      [
        line("F", "Nikola", { [DE]: "5" }),
        line("M", "Nikola", { [DE]: "4" }),
        line("?", "Eike", { [DE]: "6" }),
        line("M", "Eike", { [DE]: "3" }),
      ].join("\n"),
    );
    expect(names.get("nikola")?.gender).toBe("neutral");
    expect(names.get("eike")?.gender).toBe("neutral");
  });

  it("falls back to every country, and to a line with no frequency at all", () => {
    const names = parseNameDictContent(
      [line("F", "Siobhan", { [GB]: "6" }), line("M", "Kristof", {}), line("M", "Jörg", { [DE]: "8" })].join("\n"),
    );
    expect(names.get("siobhan")?.gender).toBe("female");
    expect(names.get("kristof")?.gender).toBe("male");
    expect(names.get("jörg")?.gender).toBe("male");
  });
});

describe("gender from a form of address", () => {
  it("lets Herr, Frau, Mr and Mrs inside the name decide", () => {
    expect(inferGender("Frau Kai Weber").gender).toBe("female");
    expect(inferGender("Herrn Andrea Rossi").gender).toBe("male");
    expect(inferGender("Mrs. Robin Smith").gender).toBe("female");
    expect(inferGender("Mr Kim Lee").gender).toBe("male");
  });
});
