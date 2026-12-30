import plugin from "@opencode/plugin"
import ui from "@opencode/ui"

interface BuiltinRule {
  effect: string
  category: string
  label: string
  pattern?: string
}

interface GuardrailsConfig {
  path: string
  enabled: boolean
  allow: string[]
  ask: string[]
  deny: string[]
  errors: string[]
  builtins?: BuiltinRule[]
}

type ListName = "allow" | "ask" | "deny"

interface RuleLists {
  allow: string[]
  ask: string[]
  deny: string[]
}

const LIST_INFO: Record<ListName, { title: string; description: string; placeholder: string }> = {
  allow: {
    title: "Allow",
    description: "Regex exceptions. A matching command always passes.",
    placeholder: "rm\\s+-rf\\s+node_modules",
  },
  ask: {
    title: "Ask",
    description: "Regex patterns that require confirmation.",
    placeholder: "npm\\s+publish",
  },
  deny: {
    title: "Deny",
    description: "Regex patterns that are always blocked.",
    placeholder: "kubectl\\s+delete\\s+namespace\\s+prod",
  },
}

export default plugin.defineWindow((ctx) => {
  const Server = ctx.GetService("Server")
  const Toast = ctx.GetService("Toast")
  const Dialog = ctx.GetService("Dialog")
  const System = ctx.GetService("System")
  const Workspace = ctx.GetService("Workspace")
  const Process = ctx.GetService("Process")
  const changed = ctx.CreateSignal()
  const editors: Record<ListName, any> = {
    allow: ctx.CreateEditor(""),
    ask: ctx.CreateEditor(""),
    deny: ctx.CreateEditor(""),
  }
  const importEditor = ctx.CreateEditor("")
  for (const name of ["allow", "ask", "deny"] as ListName[]) {
    editors[name].Changed.Connect(() => {
      editSeq++
    })
  }
  importEditor.Changed.Connect(() => {
    importSeq++
  })
  let loaded: GuardrailsConfig | null = null
  let enabled = true
  let editTarget: ListName = "allow"
  let editSeq = 0
  let importSeq = 0

  function escapeRegExp(text: string): string {
    return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  }

  async function openListForCommand(command: string, target: "allow" | "deny") {
    if (!loaded) await loadSettings()
    const lines = [...(loaded?.[target] ?? [])]
    const pattern = `^${escapeRegExp(command.trim())}$`
    if (pattern && !lines.includes(pattern)) lines.push(pattern)
    editTarget = target
    editSeq++
    editors[target].SetText(lines.join("\n"))
    Dialog.Open("edit-list")
    editors[target].Focus()
  }

  Server.OnEvent("rpc.opencode-destructive-guardrails.blocked", { allServers: true }).Connect((event) => {
    const data = (event.data ?? {}) as { message?: unknown; command?: unknown; effect?: unknown }
    const description = typeof data.message === "string" ? data.message : "Command blocked."
    const command = typeof data.command === "string" ? data.command : ""
    const isDeny = data.effect !== "ask"
    const toast: any = {
      title: "Destructive guardrails",
      description,
      variant: isDeny ? "error" : "default",
    }
    if (command) {
      toast.actions = [
        {
          label: "Add to Allow",
          variant: "primary",
          run: () => void openListForCommand(command, "allow"),
        },
      ]
      if (!isDeny) {
        toast.actions.push({
          label: "Add to Deny",
          variant: "secondary",
          run: () => void openListForCommand(command, "deny"),
        })
      }
      if (isDeny) toast.persistent = true
      else toast.duration = 15
    } else if (isDeny) {
      toast.duration = 8
    } else {
      toast.duration = 15
    }
    Toast.Show(toast)
  })

  function payloadOf(res: any): any {
    return res?.json?.output ?? res?.json?.data ?? res?.json
  }

  async function loadSettings() {
    try {
      const res = (await Server.RpcAsync("opencode-destructive-guardrails", "config", {})) as any
      const payload = payloadOf(res)
      if (!res?.ok || !payload || typeof payload !== "object") {
        Toast.Error("Destructive guardrails: settings load failed", "The server plugin did not answer. Is it enabled?")
        return
      }
      loaded = payload as GuardrailsConfig
      enabled = loaded.enabled !== false
      editors.allow.SetText((loaded.allow ?? []).join("\n"))
      editors.ask.SetText((loaded.ask ?? []).join("\n"))
      editors.deny.SetText((loaded.deny ?? []).join("\n"))
      changed.Fire()
    } catch (error) {
      Toast.Error("Destructive guardrails: settings load failed", String(error))
    }
  }

  function editorLines(editor: any): string[] {
    return editor
      .Text()
      .split("\n")
      .map((line: string) => line.trim())
      .filter(Boolean)
  }

  async function applyConfig(input: { enabled: boolean } & RuleLists): Promise<boolean> {
    try {
      const res = (await Server.RpcAsync("opencode-destructive-guardrails", "save", input)) as any
      const payload = payloadOf(res)
      if (!res?.ok || !payload?.ok) {
        Toast.Error("Destructive guardrails: save failed", typeof payload?.error === "string" ? payload.error : "save failed")
        return false
      }
      Toast.Success("Destructive guardrails: settings saved")
      await loadSettings()
      return true
    } catch (error) {
      Toast.Error("Destructive guardrails: save failed", String(error))
      return false
    }
  }

  async function saveSettings(): Promise<boolean> {
    if (!loaded) return false
    return applyConfig({
      enabled,
      allow: editorLines(editors.allow),
      ask: editorLines(editors.ask),
      deny: editorLines(editors.deny),
    })
  }

  function exportJson(): string {
    return `${JSON.stringify(
      { allow: loaded?.allow ?? [], ask: loaded?.ask ?? [], deny: loaded?.deny ?? [] },
      null,
      2,
    )}\n`
  }

  async function downloadExport() {
    try {
      const dir = await Workspace.PickDirectoryAsync({ title: "Save guardrails lists" })
      if (!dir) return
      const target = `${dir}/opencode-destructive-guardrails-lists.json`
      const quotedJson = `'${exportJson().replaceAll("'", "'\\''")}'`
      const quotedPath = `'${target.replaceAll("'", "'\\''")}'`
      const res = await Process.RunAsync({
        program: "sh",
        args: ["-c", `printf %s ${quotedJson} > ${quotedPath}`],
        timeout: 10,
      })
      if (!res.ok) {
        Toast.Error("Destructive guardrails: download failed", res.stderr || "process failed")
        return
      }
      Toast.Success(`Destructive guardrails: saved to ${target}`)
    } catch (error) {
      Toast.Error("Destructive guardrails: download failed", String(error))
    }
  }

  function parseImport(text: string): { lists: RuleLists } | { error: string } {
    let raw: unknown
    try {
      raw = JSON.parse(text)
    } catch (error) {
      return { error: `Invalid JSON: ${error instanceof Error ? error.message : String(error)}` }
    }
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      return { error: "Import must be a JSON object with allow/ask/deny lists" }
    }
    const record = raw as Record<string, unknown>
    const lists = {} as RuleLists
    for (const name of ["allow", "ask", "deny"] as ListName[]) {
      const value = record[name]
      if (value === undefined) {
        lists[name] = []
        continue
      }
      if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
        return { error: `"${name}" must be an array of strings` }
      }
      lists[name] = value as string[]
    }
    return { lists }
  }

  function unionLists(current: RuleLists, imported: RuleLists): RuleLists {
    const merged = {} as RuleLists
    for (const name of ["allow", "ask", "deny"] as ListName[]) {
      const seen = new Set<string>()
      const out: string[] = []
      for (const pattern of [...current[name], ...imported[name]]) {
        if (!seen.has(pattern)) {
          seen.add(pattern)
          out.push(pattern)
        }
      }
      merged[name] = out
    }
    return merged
  }

  async function applyImport(mode: "merge" | "replace") {
    if (!loaded) return
    const parsed = parseImport(importEditor.Text())
    if ("error" in parsed) {
      Toast.Error("Destructive guardrails: import failed", parsed.error)
      return
    }
    const current: RuleLists = { allow: loaded.allow ?? [], ask: loaded.ask ?? [], deny: loaded.deny ?? [] }
    const lists = mode === "merge" ? unionLists(current, parsed.lists) : parsed.lists
    if (await applyConfig({ enabled, ...lists })) Dialog.Close()
  }

  async function fillFromClipboard() {
    try {
      const text = await System.ClipboardTextAsync()
      if (typeof text !== "string" || !text.trim()) {
        Toast.Error("Destructive guardrails: clipboard empty", "No text found on the clipboard.")
        return
      }
      importEditor.SetText(text)
    } catch (error) {
      Toast.Error("Destructive guardrails: clipboard read failed", String(error))
    }
  }

  async function fillFromFile() {
    try {
      const paths = (await Workspace.PickFileAsync({
        title: "Import guardrails lists",
        extensions: ["json", "txt"],
      })) as string[] | null
      const path = paths?.[0]
      if (!path) return
      const quoted = `'${path.replaceAll("'", "'\\''")}'`
      const res = await Process.RunAsync({ program: "sh", args: ["-c", `cat ${quoted}`], timeout: 10 })
      if (!res.ok) {
        Toast.Error("Destructive guardrails: file read failed", res.stderr || "process failed")
        return
      }
      importEditor.SetText(res.stdout)
    } catch (error) {
      Toast.Error("Destructive guardrails: file read failed", String(error))
    }
  }

  function openEdit(target: ListName) {
    if (!loaded) return
    editTarget = target
    editSeq++
    editors[target].SetText((loaded[target] ?? []).join("\n"))
    Dialog.Open("edit-list")
    editors[target].Focus()
  }

  function openBuiltin(rule: BuiltinRule) {
    if (!loaded) return
    const target: ListName = rule.effect === "deny" ? "deny" : "ask"
    const lines = [...(loaded[target] ?? [])]
    if (rule.pattern && !lines.includes(rule.pattern)) lines.push(rule.pattern)
    editTarget = target
    editSeq++
    editors[target].SetText(lines.join("\n"))
    Dialog.Open("edit-list")
    editors[target].Focus()
  }

  function openImport() {
    importSeq++
    importEditor.SetText("")
    Dialog.Open("import-lists")
    importEditor.Focus()
  }

  ctx.AddDialog({
    id: "edit-list",
    title: "Edit patterns",
    size: "normal",
    render: (view: any) =>
      view.Memo("edit-list", `${editSeq}`, () =>
        ui.col({ gap: 10, pad: 12, h: "full" }, [
          ui.field({
            editor: editors[editTarget],
            multiline: true,
            w: "full",
            placeholder: LIST_INFO[editTarget].placeholder,
          }),
          ui.text(`${LIST_INFO[editTarget].title} — one regex per line, case-insensitive.`, {
            color: "text-weak",
            size: 12,
            wrap: true,
          }),
          ui.row({ gap: 8 }, [
            ui.spacer(),
            ui.button({ text: "Cancel", variant: "ghost", onPress: view.Handler(() => Dialog.Close()) }),
            ui.button({
              text: "Save",
              onPress: view.Handler(async () => {
                if (await saveSettings()) Dialog.Close()
              }),
            }),
          ]),
        ]),
      ),
  })

  ctx.AddDialog({
    id: "import-lists",
    title: "Import lists",
    size: "normal",
    render: (view: any) =>
      view.Memo("import-lists", `${importSeq}`, () =>
        ui.col({ gap: 10, pad: 12, h: "full" }, [
          ui.field({
            editor: importEditor,
            multiline: true,
            w: "full",
            placeholder: '{ "allow": [], "ask": [], "deny": [] }',
          }),
          ui.text(
            "Paste an exported JSON ({ allow, ask, deny }), or load it from the clipboard or a file. Merge keeps your current patterns and adds the imported ones; Replace substitutes them. Built-in rules are never included.",
            { color: "text-weak", size: 12, wrap: true },
          ),
          ui.row({ gap: 8 }, [
            ui.button({ text: "From clipboard", variant: "ghost", onPress: view.Handler(() => void fillFromClipboard()) }),
            ui.button({ text: "From file…", variant: "ghost", onPress: view.Handler(() => void fillFromFile()) }),
            ui.spacer(),
            ui.button({ text: "Cancel", variant: "ghost", onPress: view.Handler(() => Dialog.Close()) }),
          ]),
          ui.row({ gap: 8 }, [
            ui.spacer(),
            ui.button({
              text: "Merge",
              variant: "ghost",
              onPress: view.Handler(() => void applyImport("merge")),
            }),
            ui.button({ text: "Replace", onPress: view.Handler(() => void applyImport("replace")) }),
          ]),
        ]),
      ),
  })

  function listRow(view: any, target: ListName) {
    const info = LIST_INFO[target]
    const patterns = loaded?.[target] ?? []
    return ui.row({ gap: 8 }, [
      ui.col(
        { gap: 2, grow: 1, shrink: true, minW: 0, cursor: "pointer", onPress: view.Handler(() => openEdit(target)) },
        [
        ui.text(info.title, { weight: "semibold" }),
        ui.text(info.description, { color: "text-weak", size: 12, wrap: true }),
        ui.text(patterns.length > 0 ? patterns.join("\n") : "(none)", {
          color: "text-weak",
          size: 12,
          wrap: true,
          selectable: true,
        }),
      ]),
      ui.button({
        text: "Edit",
        size: "small",
        variant: "ghost",
        onPress: view.Handler(() => openEdit(target)),
      }),
    ])
  }

  function builtinsSection(view: any) {
    const groups = new Map<string, BuiltinRule[]>()
    for (const rule of loaded?.builtins ?? []) {
      const list = groups.get(rule.category) ?? []
      list.push(rule)
      groups.set(rule.category, list)
    }
    const nodes: any[] = [
      ui.text("Built-in rules (read-only)", { weight: "semibold" }),
      ui.text(
        "Always active, in addition to your lists above. An Allow entry overrides `ask` built-ins, never `deny`. " +
          "Pattern format: one JavaScript regex per line, case-insensitive (\\s is a space, \\. a literal dot). " +
          "Click a rule to open the matching list dialog with its pattern pre-filled, or use Copy to grab just the regex.",
        { color: "text-weak", size: 12, wrap: true },
      ),
    ]
    for (const [category, rules] of groups) {
      nodes.push(ui.text(category, { weight: "semibold", mt: 10 }))
      for (const rule of rules) {
        nodes.push(
          ui.col({ gap: 1 }, [
            ui.row(
              { gap: 8, cursor: "pointer", onPress: view.Handler(() => openBuiltin(rule)) },
              [
              ui.text(rule.effect.toUpperCase(), {
                color: rule.effect === "deny" ? "status-danger" : "status-warning",
                weight: "semibold",
                size: 11,
              }),
              ui.text(rule.label, { grow: 1, shrink: true, minW: 0, selectable: true }),
              ui.button({
                text: "Copy",
                size: "small",
                variant: "ghost",
                onPress: view.Handler(() => {
                  System.CopyText(rule.pattern ?? rule.label)
                  Toast.Success("Destructive guardrails: pattern copied")
                }),
              }),
            ]),
            ...(rule.pattern
              ? [
                  ui.text(rule.pattern, {
                    color: "text-weak",
                    size: 12,
                    mono: true,
                    selectable: true,
                    wrap: true,
                  }),
                ]
              : []),
          ]),
        )
      }
    }
    return ui.col({ gap: 4 }, nodes)
  }

  ctx.AddSettingsPage({
    id: "settings",
    title: "Destructive guardrails",
    render: (view: any) => {
      if (!loaded) {
        void loadSettings()
        return ui.text("Loading settings…", { color: "text-weak" })
      }
      const current = loaded
      return view.Memo("destructive-guardrails-settings", `${changed.Version()}`, () =>
        ui.col({ gap: 14, pad: 12 }, [
          ui.settingsRow(
            {
              id: "enabled",
              title: "Enabled",
              description: current.path,
              cursor: "pointer",
              onPress: view.Handler(() => {
                enabled = !enabled
                changed.Fire()
              }),
            },
            ui.switch({
              checked: enabled,
              onChange: view.Handler((event: any) => {
                enabled = event.checked === true
                changed.Fire()
              }),
            }),
          ),
          listRow(view, "allow"),
          listRow(view, "ask"),
          listRow(view, "deny"),
          ui.row({ gap: 8 }, [
            ui.button({ text: "Reload", variant: "ghost", onPress: view.Handler(() => void loadSettings()) }),
            ui.button({ text: "Save", onPress: view.Handler(() => void saveSettings()) }),
          ]),
          ui.row({ gap: 8 }, [
            ui.button({
              text: "Copy JSON",
              variant: "ghost",
              onPress: view.Handler(() => {
                System.CopyText(exportJson())
                Toast.Success("Destructive guardrails: lists copied to clipboard")
              }),
            }),
            ui.button({ text: "Download JSON", variant: "ghost", onPress: view.Handler(() => void downloadExport()) }),
            ui.button({ text: "Import…", variant: "ghost", onPress: view.Handler(() => openImport()) }),
          ]),
          ...(current.errors.length > 0
            ? [ui.text(current.errors.join("\n"), { color: "status-danger", wrap: true })]
            : []),
          builtinsSection(view),
        ]),
      )
    },
  })
})
