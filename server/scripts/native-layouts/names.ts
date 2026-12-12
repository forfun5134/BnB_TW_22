// Prints JSON { "<opcode>": "<C2S_OP name>" } from the authoritative registry (server/src/protocol/opcodes.ts).
import { C2S_OP } from "../../src/protocol/opcodes.ts";
const out: Record<string, string> = {};
for (const [k, v] of Object.entries(C2S_OP)) out[String(v)] = k;
console.log(JSON.stringify(out));
