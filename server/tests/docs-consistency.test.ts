import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

// Mechanical cross-checks between the audit documents and the code they describe. These do not prove that a
// documented claim is true; they fail when a document cites a file, environment variable, builder, or item number
// that does not exist, or when two rows share an identifier.

const ROOT = join(import.meta.dir, "..", "..");
const read = (p: string): string => readFileSync(join(ROOT, p), "utf8");

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (name.endsWith(".ts")) out.push(full);
  }
  return out;
}

const SRC_TEXT = walk(join(ROOT, "server", "src")).map((f) => readFileSync(f, "utf8")).join("\n");
const DOCS = ["server/docs/OPEN_ITEMS.md", "server/docs/PROJECT_AUDIT.md", "server/docs/PROTOCOL_SPEC.md", "README.md"];

function backticked(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]!);
}

describe("audit documents: identifiers are unique", () => {
  test("OPEN_ITEMS row numbers are unique within each section", () => {
    const text = read("server/docs/OPEN_ITEMS.md");
    const sections = text.split(/^## /m).slice(1);
    for (const sec of sections) {
      const ids = [...sec.matchAll(/^\| (\d+\.\d+) \|/gm)].map((m) => m[1]!);
      const dups = ids.filter((id, i) => ids.indexOf(id) !== i);
      expect({ section: sec.split("\n")[0], dups }).toEqual({ section: sec.split("\n")[0], dups: [] });
    }
  });
});

describe("audit documents: cited paths exist", () => {
  test("every backticked repo path in the audit documents resolves to a file or directory", () => {
    const missing: string[] = [];
    for (const doc of DOCS) {
      for (const tok of backticked(read(doc))) {
        if (!/^(server\/(src|tests|docs|scripts)|references)\/[\w.\-/]+$/.test(tok)) continue;
        if (tok.includes("*")) continue;
        // references/ is a local-only decompilation workspace (not committed). Skip its paths when absent
        // so a fresh clone still passes; when present, the paths are checked like any other.
        if (tok.startsWith("references/") && !existsSync(join(ROOT, "references"))) continue;
        if (!existsSync(join(ROOT, tok))) missing.push(`${doc}: ${tok}`);
      }
    }
    expect(missing).toEqual([]);
  });
});

describe("audit documents: cited identifiers exist in code", () => {
  test("every backticked BNB_* variable in the audit documents appears in server/src/", () => {
    const missing: string[] = [];
    for (const doc of DOCS) {
      for (const tok of backticked(read(doc))) {
        if (!/^BNB_[A-Z0-9_]+$/.test(tok)) continue;
        if (!SRC_TEXT.includes(tok)) missing.push(`${doc}: ${tok}`);
      }
    }
    expect(missing).toEqual([]);
  });

  test("every buildS2C* builder named in OPEN_ITEMS section 9 is exported from server/src/", () => {
    const sec9 = read("server/docs/OPEN_ITEMS.md").split(/^## 9\./m)[1] ?? "";
    const names = [...new Set(backticked(sec9).filter((t) => /^buildS2C\w+$/.test(t)))];
    expect(names.length).toBeGreaterThan(0);
    const missing = names.filter((n) => !new RegExp(`export function ${n}\\b`).test(SRC_TEXT));
    expect(missing).toEqual([]);
  });
});

describe("audit documents: cross-references resolve", () => {
  test("every `C.n` reference points at an item in the UDP section C of PROJECT_AUDIT", () => {
    const pa = read("server/docs/PROJECT_AUDIT.md");
    const udp = pa.slice(pa.indexOf("## UDP 盤點"), pa.indexOf("### D. UDP 硬編碼"));
    const cSection = udp.slice(udp.indexOf("### C."));
    const items = new Set([...cSection.matchAll(/^(\d+)[ab]?\. /gm)].map((m) => m[1]!));
    expect(items.size).toBeGreaterThan(10);
    const dangling: string[] = [];
    for (const doc of DOCS) {
      for (const m of read(doc).matchAll(/\bC\.(\d+)\b/g)) {
        if (!items.has(m[1]!)) dangling.push(`${doc}: C.${m[1]}`);
      }
    }
    expect(dangling).toEqual([]);
  });

  test("every row reference `見 N.N` / `（N.N）` in OPEN_ITEMS names an existing row", () => {
    const oi = read("server/docs/OPEN_ITEMS.md");
    const ids = new Set([...oi.matchAll(/^\| (\d+\.\d+) \|/gm)].map((m) => m[1]!));
    const dangling = [...oi.matchAll(/(?:見|參見|見上|（|\()\s?([1-9]\.\d+)(?=[）)、，。；;\s]|$)/gm)]
      .map((m) => m[1]!)
      .filter((id) => !ids.has(id));
    expect(dangling).toEqual([]);
  });
});
