import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { readConfig, writeConfig, writeEnabled } from "../src/config.ts"

let dir: string
let file: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "destructive-guardrails-"))
  file = join(dir, "config.json")
})

afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
})

describe("readConfig", () => {
  test("missing file means enabled with no user rules", () => {
    expect(readConfig(file)).toEqual({
      enabled: true,
      rules: { allow: [], ask: [], deny: [] },
      raw: { allow: [], ask: [], deny: [] },
      errors: [],
    })
  })

  test("parses enabled and rule lists", () => {
    writeFileSync(file, JSON.stringify({ enabled: false, allow: ["a"], ask: ["b"], deny: ["c"] }))
    const state = readConfig(file)
    expect(state.enabled).toBe(false)
    expect(state.rules.allow).toHaveLength(1)
    expect(state.rules.ask).toHaveLength(1)
    expect(state.rules.deny).toHaveLength(1)
    expect(state.raw).toEqual({ allow: ["a"], ask: ["b"], deny: ["c"] })
    expect(state.errors).toEqual([])
  })

  test("missing enabled means enabled", () => {
    writeFileSync(file, JSON.stringify({ allow: ["a"] }))
    expect(readConfig(file).enabled).toBe(true)
  })

  test("invalid JSON reports an error and stays enabled", () => {
    writeFileSync(file, "{ nope")
    const state = readConfig(file)
    expect(state.enabled).toBe(true)
    expect(state.errors.length).toBe(1)
  })

  test("non-object JSON reports an error", () => {
    writeFileSync(file, "[]")
    const state = readConfig(file)
    expect(state.enabled).toBe(true)
    expect(state.errors.length).toBe(1)
  })
})

describe("writeEnabled", () => {
  test("creates the file and keeps other keys", () => {
    expect(writeEnabled(file, false)).toEqual({ ok: true })
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ enabled: false })

    writeFileSync(file, JSON.stringify({ enabled: false, allow: ["x"], deny: ["y"] }))
    expect(writeEnabled(file, true)).toEqual({ ok: true })
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ enabled: true, allow: ["x"], deny: ["y"] })
  })

  test("refuses to overwrite invalid JSON or non-object JSON", () => {
    writeFileSync(file, "{ broken")
    expect(writeEnabled(file, true).ok).toBe(false)
    expect(readFileSync(file, "utf8")).toBe("{ broken")

    writeFileSync(file, "[]")
    expect(writeEnabled(file, true).ok).toBe(false)
    expect(readFileSync(file, "utf8")).toBe("[]")
  })
})

describe("writeConfig", () => {
  test("writes enabled and rule lists, preserving unknown keys", () => {
    writeFileSync(file, JSON.stringify({ extra: 1 }))
    const result = writeConfig(file, { enabled: false, allow: ["a"], ask: ["b"], deny: ["c"] })
    expect(result).toEqual({ ok: true })
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({
      extra: 1,
      enabled: false,
      allow: ["a"],
      ask: ["b"],
      deny: ["c"],
    })
  })

  test("creates the file when missing", () => {
    expect(writeConfig(file, { enabled: true, allow: [], ask: [], deny: [] })).toEqual({ ok: true })
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ enabled: true, allow: [], ask: [], deny: [] })
  })

  test("refuses invalid regexes without writing", () => {
    writeFileSync(file, JSON.stringify({ enabled: true, allow: ["ok"] }))
    const result = writeConfig(file, { enabled: true, allow: ["("], ask: [], deny: [] })
    expect(result.ok).toBe(false)
    expect(result.error).toContain("invalid regex")
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ enabled: true, allow: ["ok"] })
  })

  test("refuses to overwrite invalid JSON", () => {
    writeFileSync(file, "{ broken")
    expect(writeConfig(file, { enabled: true, allow: [], ask: [], deny: [] }).ok).toBe(false)
    expect(readFileSync(file, "utf8")).toBe("{ broken")
  })
})
