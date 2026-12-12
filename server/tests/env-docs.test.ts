import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

// Every operator-facing `BNB_*` setting in the source must be documented in README.md. Otherwise an operator has no
// way to learn that a hardcoded value became configurable (or that a new knob exists).
const root = join(import.meta.dir, "..", "..");

function walkTs(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walkTs(full));
    else if (full.endsWith(".ts")) out.push(full);
  }
  return out;
}

describe("BNB_* settings are documented", () => {
  const names = new Set<string>();
  for (const file of walkTs(join(root, "server", "src"))) {
    for (const m of readFileSync(file, "utf8").matchAll(/"(BNB_[A-Z0-9_]+)"/g)) names.add(m[1]!);
  }
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const example = readFileSync(join(root, "server", ".env.example"), "utf8");

  test("every BNB_* literal in src appears in README.md", () => {
    const missing = [...names].filter((n) => !readme.includes(`\`${n}\``));
    expect(missing).toEqual([]);
  });

  test("every BNB_* literal in src appears in .env.example (commented or set)", () => {
    const missing = [...names].filter((n) => !example.includes(n));
    expect(missing).toEqual([]);
  });

  test("the scan finds the configuration surface (guards against a broken regex)", () => {
    expect(names.size).toBeGreaterThan(100);
    expect(names.has("BNB_ADMIN_AUDIT_IP_MODE")).toBe(true);
  });
});
