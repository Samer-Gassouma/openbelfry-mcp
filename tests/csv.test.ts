import { describe, expect, it } from "vitest";
import { escapeCsvField, recordsToCsv, serializeCsv } from "../src/utils/csv.js";

/** Minimal RFC 4180 parser used to verify round-trips in tests. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      field += ch;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      i += 1;
    } else if (ch === ",") {
      row.push(field);
      field = "";
      i += 1;
    } else if (ch === "\r" && text[i + 1] === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 2;
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 1;
    } else {
      field += ch;
      i += 1;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

describe("RFC 4180 CSV serialization", () => {
  it("leaves plain fields alone and quotes only when required", () => {
    expect(escapeCsvField("plain")).toBe("plain");
    expect(escapeCsvField(42)).toBe("42");
    expect(escapeCsvField(true)).toBe("true");
    expect(escapeCsvField(null)).toBe("");
    expect(escapeCsvField(undefined)).toBe("");
    expect(escapeCsvField("a,b")).toBe('"a,b"');
    expect(escapeCsvField('say "hi"')).toBe('"say ""hi"""');
    expect(escapeCsvField("line1\nline2")).toBe('"line1\nline2"');
    expect(escapeCsvField("line1\r\nline2")).toBe('"line1\r\nline2"');
  });

  it("serializes headers and rows with CRLF and proper quoting", () => {
    const csv = serializeCsv(
      ["id", "name", "note"],
      [
        [1, 'Smith, "Jo"', "line1\nline2"],
        [2, "plain", null],
        [3, undefined, "ok"],
      ],
    );
    expect(csv).toBe(
      'id,name,note\r\n1,"Smith, ""Jo""","line1\nline2"\r\n2,plain,\r\n3,,ok\r\n',
    );
    const parsed = parseCsv(csv);
    expect(parsed).toEqual([
      ["id", "name", "note"],
      ["1", 'Smith, "Jo"', "line1\nline2"],
      ["2", "plain", ""],
      ["3", "", "ok"],
    ]);
  });

  it("round-trips commas, quotes, newlines and unicode", () => {
    const values = [
      "simple",
      "comma,inside",
      'quote "inside"',
      "both, \"yes\"",
      "multi\r\nline\nfield",
      "  spaces  ",
      "café — ok",
      "",
    ];
    const csv = serializeCsv(["value"], values.map((v) => [v]));
    const parsed = parseCsv(csv);
    expect(parsed[0]).toEqual(["value"]);
    expect(parsed.slice(1).map((r) => r[0])).toEqual(values);
  });

  it("serializes records with explicit or inferred columns", () => {
    const records = [
      { a: 1, b: "x,y" },
      { a: 2, b: null, c: "extra" },
    ];
    expect(recordsToCsv(records, ["b", "a"])).toBe('b,a\r\n"x,y",1\r\n,2\r\n');
    expect(recordsToCsv(records)).toBe('a,b,c\r\n1,"x,y",\r\n2,,extra\r\n');
  });

  it("writes header-only CSV for empty datasets", () => {
    expect(serializeCsv(["id", "state"], [])).toBe("id,state\r\n");
  });

  it("handles empty strings vs null consistently", () => {
    const csv = serializeCsv(["a", "b"], [["", null]]);
    expect(csv).toBe("a,b\r\n,\r\n");
  });
});
