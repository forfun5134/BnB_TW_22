// Prints JSON: { "<opcode>": { name, reads: "strict" | "lenient" | "none" | "unhandled", file } }
// for every C2S opcode. Classification is textual: a case block that contains `remaining !==` or
// `remaining <` (guard) is "strict"; one that only uses `remaining >=`/`remaining >` ternaries is "lenient".
import { C2S_OP } from "../../src/protocol/opcodes.ts";
import { readFileSync, readdirSync } from "fs";
import { join } from "path";

const dir = join(import.meta.dir, "../../src/server/handlers");
const files = readdirSync(dir).filter((f) => f.endsWith(".ts")).map((f) => join(dir, f));
const out: Record<string, { name: string; reads: string; file: string }> = {};
const names = new Map<string, string>(Object.entries(C2S_OP).map(([k, v]) => [String(v), k]));
for (const [v, name] of names) out[v] = { name, reads: "unhandled", file: "" };
for (const f of files) {
  const text = readFileSync(f, "utf8");
  const labels = [...text.matchAll(/case C2S_OP\.(\w+)/g)];
  labels.forEach((m, i) => {
    const name = m[1];
    const start = m.index!;
    const end = i + 1 < labels.length ? labels[i + 1].index! : text.length;
    const block = text.slice(start, Math.min(end, start + 1500));
    const opv = String((C2S_OP as Record<string, number>)[name]);
    // strict: exact-length check (remaining !== N) or a fixed-width read guarded by equality
    // lenient: optional trailing read (remaining >= N ? read : default)
    // min-guard: only a minimum-length early return (remaining < N), no optional tail
    const strict = /remaining\s*(!==|===)\s*\d/.test(block);
    const lenient = /remaining\s*(>=|>)\s*\d\s*\?/.test(block);
    const minGuard = /remaining\s*<\s*\d/.test(block);
    // parseCreateAccountRequest (C2S 4) reads with mark/reset and exact-consumption checks, which the textual
    // patterns above cannot see. Its exactness is verified by tests/native-strict-reads.test.ts.
    const helperStrict = /parseCreateAccountRequest\(r\)/.test(block);
    const reads = helperStrict || strict ? "strict" : lenient ? "lenient" : minGuard ? "min-guard" : "none";
    // a label reached through fallthrough keeps the first non-"none" reading
    if (out[opv] && (out[opv].reads === "unhandled" || reads !== "none")) {
      out[opv] = { name, reads, file: f.split("/handlers/")[1] };
    }
  });
}
console.log(JSON.stringify(out));
