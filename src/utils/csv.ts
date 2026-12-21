/**
 * Strict RFC 4180 CSV serialization.
 *
 * - Fields are separated by commas, records end with CRLF.
 * - A field containing a comma, double quote, CR or LF is wrapped in double quotes.
 * - Double quotes inside a quoted field are doubled ("").
 * - null and undefined become empty fields.
 * - Header row is always written first.
 */

export type CsvScalar = string | number | boolean | bigint | null | undefined;

export interface CsvSerializeOptions {
  /** Line terminator. RFC 4180 says CRLF; kept configurable for callers that need LF. */
  eol?: "\r\n" | "\n";
  /** Always quote every field (allowed by RFC 4180, useful for uniform consumers). */
  quoteAll?: boolean;
}

/** Serialize one value as an RFC 4180 field. */
export function escapeCsvField(value: unknown, options: CsvSerializeOptions = {}): string {
  if (value === null || value === undefined) return options.quoteAll ? '""' : "";
  let text: string;
  if (typeof value === "string") text = value;
  else if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    text = String(value);
  } else if (value instanceof Date) {
    text = Number.isNaN(value.getTime()) ? "" : value.toISOString();
  } else {
    text = JSON.stringify(value) ?? "";
  }
  const needsQuotes = options.quoteAll === true || /[",\r\n]/.test(text);
  if (!needsQuotes) return text;
  return `"${text.replace(/"/g, '""')}"`;
}

/** Serialize a header row and rows of cells into RFC 4180 CSV text. */
export function serializeCsv(
  headers: readonly string[],
  rows: ReadonlyArray<ReadonlyArray<unknown>>,
  options: CsvSerializeOptions = {},
): string {
  const eol = options.eol ?? "\r\n";
  const lines: string[] = [];
  lines.push(headers.map((h) => escapeCsvField(h, options)).join(","));
  for (const row of rows) {
    const cells = Array.from({ length: headers.length }, (_, i) =>
      escapeCsvField(row[i], options),
    );
    lines.push(cells.join(","));
  }
  return lines.join(eol) + eol;
}

/** Serialize an array of records (objects) into CSV, using `columns` or the union of keys. */
export function recordsToCsv(
  records: ReadonlyArray<Record<string, unknown>>,
  columns?: readonly string[],
  options: CsvSerializeOptions = {},
): string {
  let cols = columns;
  if (!cols) {
    const seen = new Set<string>();
    for (const record of records) {
      for (const key of Object.keys(record)) seen.add(key);
    }
    cols = [...seen];
  }
  const rows = records.map((record) => cols!.map((key) => record[key]));
  return serializeCsv(cols, rows, options);
}
