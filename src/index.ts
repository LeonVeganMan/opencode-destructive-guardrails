import { Plugin } from "@opencode/plugin"
import { homedir } from "node:os"
import { join } from "node:path"
import { readConfig, writeConfig, writeEnabled } from "./config.ts"
import { builtinSummaries, checkCommand, type Match } from "./guard.ts"
import { DestructiveGuardrailsRpc } from "./rpc.ts"

export function configPath(): string {
  const base = process.env.XDG_CONFIG_HOME || join(homedir(), ".config")
  return join(base, "opencode", "opencode-destructive-guardrails.json")
}

const CATEGORY_LABELS: Record<string, string> = {
  filesystem: "filesystem",
  database: "database",
  git: "git",
  system: "system",
  container: "container/cloud",
  network: "network",
  redirect: "redirect",
  user: "user rule",
}

function messageFor(match: Match): string {
  const category = CATEGORY_LABELS[match.category] ?? match.category
  if (match.effect === "deny") return `Command blocked (${category}): ${match.label}.`
  return `Dangerous command (${category}): ${match.label}. Confirm only if you are sure.`
}

function statusText(path: string, state: ReturnType<typeof readConfig>): string {
  const status = state.enabled ? "ENABLED" : "DISABLED"
  const rules = `allow ${state.rules.allow.length}, ask ${state.rules.ask.length}, deny ${state.rules.deny.length}`
  const errors = state.errors.length > 0 ? ` — ${state.errors.length} configuration error(s) (see log)` : ""
  return `Destructive guardrails: ${status}. Config: ${path} (user rules: ${rules})${errors}.`
}

const destructiveGuardrails = Plugin.define({
  id: "opencode-destructive-guardrails",
  async setup(ctx) {
    const rpc = await ctx.rpc.register(DestructiveGuardrailsRpc, {
      config: async () => {
        const path = configPath()
        const state = readConfig(path)
        return {
          path,
          enabled: state.enabled,
          allow: state.raw.allow,
          ask: state.raw.ask,
          deny: state.raw.deny,
          errors: state.errors,
          builtins: builtinSummaries(),
        }
      },
      save: async (input) => {
        const data = input as { enabled: boolean; allow: string[]; ask: string[]; deny: string[] }
        const result = writeConfig(configPath(), data)
        return result.ok ? { ok: true } : { ok: false, error: result.error }
      },
    }).catch((error) => {
      console.error(
        `[opencode-destructive-guardrails] rpc registration failed: ${error instanceof Error ? error.message : String(error)}`,
      )
      return undefined
    })

    await ctx.permission.hook("evaluate", (event) => {
      if (event.action !== "shell") return
      if (event.effect === "deny") return

      const path = configPath()
      const config = readConfig(path)
      for (const error of config.errors) {
        console.error(`[opencode-destructive-guardrails] ${error}`)
      }
      if (!config.enabled) return

      let worst: Match | null = null
      let worstCommand = ""
      for (const resource of event.resources) {
        if (typeof resource !== "string" || !resource) continue
        const match = checkCommand(resource, config.rules)
        if (!match) continue
        if (match.effect === "deny") {
          worst = match
          worstCommand = resource
          break
        }
        if (!worst) {
          worst = match
          worstCommand = resource
        }
      }
      if (!worst) return

      event.effect = worst.effect
      event.message = messageFor(worst)
      if (rpc) {
        void rpc.events.emit("blocked", {
          sessionID: event.sessionID,
          command: worstCommand,
          message: event.message,
          effect: worst.effect,
        }).catch((error) => {
          console.error(
            `[opencode-destructive-guardrails] blocked event failed: ${error instanceof Error ? error.message : String(error)}`,
          )
        })
      }
    })

    await ctx.command.transform((editor) => {
      editor.add({
        name: "guardrails",
        description: "Destructive guardrails: on | off | status | toggle",
        execute: async ({ sessionID, prompt }) => {
          const path = configPath()
          const arg = (prompt.text ?? "").trim().toLowerCase().split(/\s+/)[0] ?? ""
          const state = readConfig(path)
          let text: string

          if (arg === "" || arg === "status") {
            text = statusText(path, state)
          } else if (arg === "on" || arg === "off" || arg === "toggle") {
            const enabled = arg === "toggle" ? !state.enabled : arg === "on"
            const result = writeEnabled(path, enabled)
            text = result.ok
              ? enabled
                ? "Destructive guardrails ENABLED."
                : "Destructive guardrails DISABLED. Re-enable with /guardrails on."
              : `Cannot update ${path}: ${result.error}`
          } else {
            text = "Usage: /guardrails on | off | status | toggle"
          }

          await ctx.session.synthetic({ sessionID, text })
        },
      })
    })
  },
})

export default destructiveGuardrails
