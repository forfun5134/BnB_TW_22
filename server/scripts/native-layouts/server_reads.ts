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
// Top-level handler functions by name. A case label often only delegates (`handleX(rt, session, r)`); the delegated
// body is part of what the case reads, so it is analysed together with the case block.
const bodies = new Map<string, string>();
for (const f of files) {
  for (const part of readFileSync(f, "utf8").split(/^(?=(?:export )?function )/m)) {
    const m = part.match(/^(?:export )?function (\w+)/);
    if (m) bodies.set(m[1], part);
  }
}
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
    // hasExactly(N) / tryStr() are the exact-consumption helpers used by the round-41 strict reads.
    const delegated = [...block.matchAll(/\b(handle\w+)\(\s*rt\s*,\s*session\s*,\s*r\s*\)/g)].map((x) => x[1]!);
    // One more level: helpers that take the reader (`tryX(r)`, `parseX(r)`, `readX(r)`) are part of the read too.
    const helperCalls = [...[block, ...delegated.map((n) => bodies.get(n) ?? "")].join("\n").matchAll(/\b((?:try|parse|read)\w+)\(\s*r\s*\)/g)].map((x) => x[1]!);
    const analysed = [block, ...delegated.map((n) => bodies.get(n) ?? ""), ...helperCalls.map((n) => bodies.get(n) ?? "")].join("\n");
    const strict = /remaining\s*(!==|===)\s*\d/.test(analysed) || /hasExactly\(|\.tryStr\(/.test(analysed);
    const lenient = /remaining\s*(>=|>)\s*\d\s*\?/.test(analysed);
    const minGuard = /remaining\s*<\s*\d/.test(analysed);
    // parseCreateAccountRequest (C2S 4) reads with mark/reset and exact-consumption checks, which the textual
    // patterns above cannot see. Its exactness is verified by server/tests/native-strict-reads.test.ts.
    const helperStrict = /parseCreateAccountRequest\(r\)/.test(analysed);
    // An optional tail (lenient) wins over an exact check in the same analysed text: a mixed body is not strict.
    const reads = helperStrict ? "strict" : lenient ? "lenient" : strict ? "strict" : minGuard ? "min-guard" : "none";
    // a label reached through fallthrough keeps the first non-"none" reading
    if (out[opv] && (out[opv].reads === "unhandled" || reads !== "none")) {
      out[opv] = { name, reads, file: f.split("/handlers/")[1] };
    }
  });
}
console.log(JSON.stringify(out));
