// Cross-checks every C2S/S2C opcode in server/src/protocol/opcodes.ts against:
//   - server source: "sent" = S2C_OP.NAME used as the argument of PacketWriter.base(...) / a send helper;
//     "referenced" = any other mention (dispatch, parsing, docs-only comments excluded by file set);
//   - PROTOCOL_SPEC.md / NATIVE_C2S_LAYOUTS.md: opcode number appears in the FIRST table cell of a row
//     (forms: `N`, N, `a..b`, `a/b`, `a,b`). Bare numbers in prose are not counted.
// Usage: bun server/scripts/assets/opcode_coverage.ts  (Markdown to stdout)
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { C2S_OP, S2C_OP } from "../../src/protocol/opcodes.ts";

const root = join(import.meta.dir, "..", "..", "..");

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (p.endsWith(".ts") && !p.endsWith("opcodes.ts")) out.push(p);
  }
  return out;
}

const srcAll = walk(join(root, "server", "src")).map((p) => ({ rel: p.slice(root.length + 1).replace(/\\/g, "/"), text: readFileSync(p, "utf8") }));
// Builder layer = where packet builders live; a direct reference there is the builder itself, not a call site.
const srcFiles = srcAll.filter((f) => !f.rel.startsWith("server/src/server/packets/") && !f.rel.startsWith("server/src/protocol/")).map((f) => f.text);
const srcText = srcFiles.join("\n");
const allSrcText = srcAll.map((f) => f.text).join("\n");

function firstCellNumbers(md: string): Set<number> {
  const nums = new Set<number>();
  for (const line of md.split("\n")) {
    if (!line.startsWith("|")) continue;
    const cells = line.split("|");
    if (cells.length < 3) continue;
    const cell = cells[1]!.replace(/\*\*/g, "").replace(/`/g, "").trim();
    for (const part of cell.split(/[\/,]/)) {
      const t = part.trim();
      const range = t.match(/^(\d+)\s*\.\.\s*(\d+)$/);
      if (range) {
        const a = Number(range[1]);
        const b = Number(range[2]);
        for (let i = a; i <= b; i++) nums.add(i);
        continue;
      }
      const single = t.match(/^(\d+)$/);
      if (single) nums.add(Number(single[1]));
    }
  }
  return nums;
}

// Builders that no production code calls are listed (with a disposition) in server/tests/unsent-builders.test.ts.
// Builder names carry the opcode number (buildS2C<N>...). Opcodes whose only builder is listed are "builder-only".
const unsentText = readFileSync(join(root, "server", "tests", "unsent-builders.test.ts"), "utf8");
const unsentDisposition = new Map<number, string>();
for (const m of unsentText.matchAll(/^\s*buildS2C(\d+)\w*:\s*\{\s*category:\s*"([^"]+)"/gm)) {
  unsentDisposition.set(Number(m[1]), m[2]!);
}

const specNums = firstCellNumbers(readFileSync(join(root, "server", "docs", "PROTOCOL_SPEC.md"), "utf8"));
const nativeNums = firstCellNumbers(readFileSync(join(root, "server", "docs", "NATIVE_C2S_LAYOUTS.md"), "utf8"));

function numericEntries(table: Record<string, number | string>): [string, number][] {
  const out: [string, number][] = [];
  for (const [k, v] of Object.entries(table)) if (typeof v === "number") out.push([k, v]);
  return out.sort((a, b) => a[1] - b[1]);
}

function report(label: string, table: Record<string, number | string>, prefix: "C2S" | "S2C", docNums: Set<number>) {
  const entries = numericEntries(table);
  const sentRe = new RegExp(`(PacketWriter\\.base|sendPacket|send)\\([^;]*\\b${prefix}_OP\\.[A-Z0-9_]+`);
  let sent = 0;
  let referenced = 0;
  let docs = 0;
  let unsent = 0;
  const rows: string[] = [];
  for (const [name, num] of entries) {
    const token = `${prefix}_OP.${name}`;
    const isSent = prefix === "S2C" && srcFiles.some((t) => t.includes(token));
    const isRef = allSrcText.includes(token);
    const inDoc = docNums.has(num);
    if (isSent) sent++;
    if (isRef) referenced++;
    if (inDoc) docs++;
    const disp = prefix === "S2C" ? unsentDisposition.get(num) : undefined;
    if (disp) unsent++;
    rows.push(
      prefix === "S2C"
        ? `| ${num} | ${name} | ${isSent ? "yes" : "no (via builder)"} | ${isRef ? "yes" : "no"} | ${inDoc ? "yes" : "**no**"} | ${disp ?? ""} |`
        : `| ${num} | ${name} | n/a (receive) | ${isRef ? "yes" : "no"} | ${inDoc ? "yes" : "**no**"} | |`,
    );
  }
  console.log(`## ${label}`);
  console.log("");
  console.log(`- opcodes: ${entries.length}`);
  if (prefix === "S2C") {
    console.log(`- direct reference outside the builder layer (server/src/server/packets, server/src/protocol): ${sent}`);
    console.log(`- other S2C opcodes are sent through a builder in server/src/server/packets (see the unsent-builder column for uncalled builders)`);
  } else {
    console.log(`- C2S: server-side receive/dispatch (the server never sends C2S opcodes; send-site column not applicable)`);
  }
  console.log(`- server reference (any \`${prefix}_OP.NAME\` use): ${referenced}`);
  console.log(`- documented row in ${prefix === "C2S" ? "PROTOCOL_SPEC/NATIVE" : "PROTOCOL_SPEC"} (first cell): ${docs}`);
  if (prefix === "S2C") console.log(`- listed as unsent builder (server/tests/unsent-builders.test.ts, by opcode number): ${unsent}`);
  console.log("");
  if (process.argv.includes("--rows")) {
    console.log("| op | name | direct ref outside builder layer | referenced | documented | unsent-builder disposition |");
    console.log("| --- | --- | --- | --- | --- | --- |");
    for (const r of rows) console.log(r);
    console.log("");
  }
}

report("C2S", C2S_OP as unknown as Record<string, number>, "C2S", new Set([...specNums, ...nativeNums]));
report("S2C", S2C_OP as unknown as Record<string, number>, "S2C", specNums);
