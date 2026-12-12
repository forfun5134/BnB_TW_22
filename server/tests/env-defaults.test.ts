import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";

// The README settings table is the operator-facing contract. Two properties keep it honest:
//  1. Writing a documented literal default explicitly yields exactly the same config as leaving the variable unset.
//  2. A blank value (`BNB_X=`, as copied from an env file) is the same as unset for every setting.

const readme = readFileSync(join(import.meta.dir, "..", "..", "README.md"), "utf8");
const rows = readme.split("\n").filter((line) => line.startsWith("| `BNB_"));
const names = [...new Set(rows.map((line) => line.split("|")[1]!.trim().replace(/`/g, "")))];

function clearBnb(): void {
  for (const key of Object.keys(process.env)) if (key.startsWith("BNB_")) delete process.env[key];
}

/** Snapshot the full config under a given environment; a thrown error is part of the snapshot. */
function snapshot(env: Record<string, string>): string {
  const saved = { ...process.env };
  try {
    clearBnb();
    Object.assign(process.env, env);
    return JSON.stringify(loadConfig());
  } catch (error) {
    return `THROW ${String(error)}`;
  } finally {
    clearBnb();
    Object.assign(process.env, saved);
  }
}

describe("README settings table", () => {
  test("the table covers the configuration surface (guards against a broken parser)", () => {
    expect(names.length).toBeGreaterThan(100);
    expect(names).toContain("BNB_ADMIN_AUDIT_IP_MODE");
  });

  test("blank values are treated as unset for every setting", () => {
    const unset = snapshot({});
    const differing = names.filter((name) => snapshot({ [name]: "" }) !== unset);
    expect(differing).toEqual([]);
  });

  test("writing the documented literal default explicitly equals leaving the variable unset", () => {
    const unset = snapshot({});
    const checked: string[] = [];
    const mismatches: string[] = [];
    for (const row of rows) {
      const cells = row.split("|").map((cell) => cell.trim());
      const name = cells[1]!.replace(/`/g, "");
      const match = (cells[2] ?? "").match(/^`([^`]*)`/);
      if (!match) continue;
      const value = match[1]!;
      // Only plain literals can be written back verbatim. Expressions ("BNB_LOGIN_PORT + 1"), quoted empties,
      // and descriptive defaults are not literal values and are covered by the blank-value test above.
      if (!/^[A-Za-z0-9._:/-]+$/.test(value)) continue;
      checked.push(name);
      if (snapshot({ [name]: value }) !== unset) mismatches.push(`${name}=${value}`);
    }
    expect(checked.length).toBeGreaterThan(90);
    expect(mismatches).toEqual([]);
  });
});
