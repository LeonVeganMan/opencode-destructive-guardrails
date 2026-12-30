import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { compileRules, emptyRules, type UserRules } from "./guard.ts"

export interface RuleLists {
  allow: string[]
  ask: string[]
  deny: string[]
}

export interface ConfigState {
  enabled: boolean
  rules: UserRules
  raw: RuleLists
  errors: string[]
}

export interface WriteResult {
  ok: boolean
  error?: string
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function emptyLists(): RuleLists {
  return { allow: [], ask: [], deny: [] }
}

function rawLists(raw: Record<string, unknown>): RuleLists {
  const pick = (name: "allow" | "ask" | "deny"): string[] => {
    const value = raw[name]
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
  }
  return { allow: pick("allow"), ask: pick("ask"), deny: pick("deny") }
}

export function readConfig(path: string): ConfigState {
  let text: string | null = null
  try {
    text = readFileSync(path, "utf8")
  } catch (error) {
    if ((error as { code?: string }).code !== "ENOENT") {
      return { enabled: true, rules: emptyRules(), raw: emptyLists(), errors: [`cannot read ${path}: ${errorText(error)}`] }
    }
  }
  if (text === null) return { enabled: true, rules: emptyRules(), raw: emptyLists(), errors: [] }

  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (error) {
    return { enabled: true, rules: emptyRules(), raw: emptyLists(), errors: [`invalid JSON in ${path}: ${errorText(error)}`] }
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { enabled: true, rules: emptyRules(), raw: emptyLists(), errors: [`${path} must contain a JSON object`] }
  }
  const { rules, errors } = compileRules(raw)
  const enabled = (raw as Record<string, unknown>).enabled !== false
  return { enabled, rules, raw: rawLists(raw as Record<string, unknown>), errors }
}

type ObjectFile = { ok: true; current: Record<string, unknown> } | { ok: false; error: string }

function readObjectFile(path: string): ObjectFile {
  let text: string | null = null
  try {
    text = readFileSync(path, "utf8")
  } catch (error) {
    if ((error as { code?: string }).code !== "ENOENT") {
      return { ok: false, error: `cannot read ${path}: ${errorText(error)}` }
    }
  }
  if (text === null) return { ok: true, current: {} }
  try {
    const parsed: unknown = JSON.parse(text)
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: `${path} must contain a JSON object` }
    }
    return { ok: true, current: parsed as Record<string, unknown> }
  } catch (error) {
    return { ok: false, error: `invalid JSON in ${path}: ${errorText(error)}` }
  }
}

function writeObjectFile(path: string, current: Record<string, unknown>): WriteResult {
  try {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, `${JSON.stringify(current, null, 2)}\n`, "utf8")
  } catch (error) {
    return { ok: false, error: `cannot write ${path}: ${errorText(error)}` }
  }
  return { ok: true }
}

export function writeEnabled(path: string, enabled: boolean): WriteResult {
  const file = readObjectFile(path)
  if (!file.ok) return file
  file.current.enabled = enabled
  return writeObjectFile(path, file.current)
}

export interface WriteConfigInput extends RuleLists {
  enabled: boolean
}

export function writeConfig(path: string, next: WriteConfigInput): WriteResult {
  const { errors } = compileRules({ allow: next.allow, ask: next.ask, deny: next.deny })
  if (errors.length > 0) return { ok: false, error: errors.join("; ") }
  const file = readObjectFile(path)
  if (!file.ok) return file
  file.current.enabled = next.enabled
  file.current.allow = next.allow
  file.current.ask = next.ask
  file.current.deny = next.deny
  return writeObjectFile(path, file.current)
}
