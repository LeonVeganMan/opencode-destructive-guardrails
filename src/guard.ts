export type Effect = "ask" | "deny"

export interface Match {
  effect: Effect
  category: string
  label: string
  source: "builtin" | "user"
}

export interface UserRules {
  allow: RegExp[]
  ask: RegExp[]
  deny: RegExp[]
}

export interface CompiledRules {
  rules: UserRules
  errors: string[]
}

export function emptyRules(): UserRules {
  return { allow: [], ask: [], deny: [] }
}

export function compileRules(raw: unknown): CompiledRules {
  const errors: string[] = []
  const build = (name: "allow" | "ask" | "deny"): RegExp[] => {
    const value = raw !== null && typeof raw === "object" ? (raw as Record<string, unknown>)[name] : undefined
    if (value === undefined) return []
    if (!Array.isArray(value)) {
      errors.push(`"${name}" must be an array of regex strings`)
      return []
    }
    const out: RegExp[] = []
    for (const item of value) {
      if (typeof item !== "string" || item.length === 0) {
        errors.push(`"${name}" contains a non-string or empty entry`)
        continue
      }
      try {
        out.push(new RegExp(item, "i"))
      } catch (error) {
        errors.push(`invalid regex in "${name}": ${item} (${error instanceof Error ? error.message : String(error)})`)
      }
    }
    return out
  }
  return { rules: { allow: build("allow"), ask: build("ask"), deny: build("deny") }, errors }
}

interface PatternRule {
  re: RegExp
  label: string
}

const SQL_DENY: PatternRule[] = [
  { re: /\bDROP\s+DATABASE\b/i, label: "DROP DATABASE" },
  { re: /\bDROP\s+KEYSPACE\b/i, label: "DROP KEYSPACE" },
  { re: /\.dropDatabase\s*\(/i, label: "dropDatabase()" },
]

const SQL_ASK: PatternRule[] = [
  { re: /\bDROP\s+TABLE\b/i, label: "DROP TABLE" },
  { re: /\bDROP\s+SCHEMA\b/i, label: "DROP SCHEMA" },
  { re: /\bDROP\s+VIEW\b/i, label: "DROP VIEW" },
  { re: /\bTRUNCATE\s+(?:TABLE\s+)?[`"\w]/i, label: "TRUNCATE" },
  { re: /\bALTER\s+TABLE\b[^;\n]*\bDROP\s+COLUMN\b/i, label: "ALTER TABLE ... DROP COLUMN" },
  { re: /\bDELETE\s+FROM\b(?![^;\n]*\bWHERE\b)[^;\n]*/i, label: "DELETE FROM without WHERE" },
  { re: /\bFLUSHALL\b|\bFLUSHDB\b/i, label: "FLUSHALL/FLUSHDB (Redis)" },
]

const GIT_ASK: PatternRule[] = [
  {
    re: /\bgit\s+push\b[^;\n|&]*(?:--force(?![\w-])|(?<=\s)-[a-zA-Z]*f[a-zA-Z]*(?=\s|$))/i,
    label: "git push --force",
  },
  { re: /\bgit\s+reset\b[^;\n|&]*--hard\b/i, label: "git reset --hard" },
  { re: /\bgit\s+clean\b[^;\n|&]*(?<=\s)-[a-zA-Z]*f[a-zA-Z]*(?=\s|$)/i, label: "git clean -f" },
  { re: /\bgit\s+branch\b[^;\n|&]*(?<=\s)-[a-zA-Z]*D[a-zA-Z]*(?=\s|$)/, label: "git branch -D" },
  { re: /\bgit\s+checkout\b[^;\n|&]*\s--\s+\.(?:\s|$)/i, label: "git checkout -- ." },
  { re: /\bgit\s+restore\b[^;\n|&]*\s\.(?:\s|$)/i, label: "git restore ." },
  { re: /\bgit\s+stash\s+(?:drop|clear)\b/i, label: "git stash drop/clear" },
  { re: /\bgit\s+filter-branch\b/i, label: "git filter-branch" },
  { re: /\bgit\s+reflog\s+expire\b/i, label: "git reflog expire" },
]

const SYSTEM_ASK: PatternRule[] = [
  { re: /\bchmod\b[^;\n|&]*\s777\s+\/(?=\s|$|[;&|])/i, label: "chmod 777 /" },
  { re: /\bchown\b[^;\n|&]*-R\b[^;\n|&]*\s\/(?=\s|$|[;&|])/i, label: "chown -R ... /" },
  { re: /\bkill\s+-9\s+-1\b/i, label: "kill -9 -1" },
]

const CONTAINER_ASK: PatternRule[] = [
  {
    re: /\b(?:docker|podman)\s+(?:rm|rmi)\b[^;\n|&]*(?:--force\b|(?<=\s)-[a-zA-Z]*f[a-zA-Z]*(?=\s|$))/i,
    label: "docker rm -f",
  },
  { re: /\b(?:docker|podman)\s+(?:system|volume|image)\s+prune\b/i, label: "docker prune" },
  { re: /\bkubectl\s+delete\b/i, label: "kubectl delete" },
  { re: /\bterraform\s+destroy\b/i, label: "terraform destroy" },
  { re: /\baws\s+s3\s+rm\b[^;\n|&]*--recursive\b/i, label: "aws s3 rm --recursive" },
  { re: /\baws\s+ec2\s+terminate-instances\b/i, label: "aws ec2 terminate-instances" },
]

const NETWORK_ASK: PatternRule[] = [
  { re: /\b(?:curl|wget)\b[^\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i, label: "download piped to shell (curl|sh)" },
  { re: /\biptables\s+-F\b/i, label: "iptables -F" },
  { re: /\bufw\s+reset\b/i, label: "ufw reset" },
]

const REDIRECT_ASK: PatternRule[] = [
  { re: /(?<![0-9>])>(?![>&])\s*\/etc\//, label: "overwrite in /etc" },
  {
    re: /(?<![0-9>])>(?![>&])\s*(?:~|\$HOME|\$\{HOME\})\/\.(?:env\b|bashrc\b|zshrc\b|profile\b)/,
    label: "overwrite of a home dotfile",
  },
  { re: /(?<![0-9>])>(?![>&])\s*(?:~|\$HOME|\$\{HOME\})\/\.ssh\//, label: "overwrite in ~/.ssh" },
  { re: /(?<![0-9>])>(?![>&])\s*\.env(?=\s|$|[;&|])/, label: "overwrite of .env" },
  { re: /(?<![0-9>])>(?![>&])\s*\.git\/config\b/, label: "overwrite of .git/config" },
]

const DEVICE_REDIRECT_DENY: PatternRule[] = [
  {
    re: /(?<![0-9>])>(?![>&])\s*\/dev\/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|disk\d|md\d|loop\d)/i,
    label: "write to a block device",
  },
]

const SYSTEM_DIRS = [
  "/etc",
  "/usr",
  "/var",
  "/boot",
  "/bin",
  "/sbin",
  "/lib",
  "/lib64",
  "/opt",
  "/root",
  "/dev",
  "/proc",
  "/sys",
  "/home",
  "/mnt",
  "/srv",
  "/media",
]

function splitSegments(command: string): string[] {
  return command
    .split(/\s*(?:&&|\|\||[;|\n])\s*/)
    .map((segment) => segment.trim())
    .filter(Boolean)
}

function tokenize(segment: string): string[] {
  const tokens = segment.match(/(?:'[^']*'|"[^"]*"|\S+)/g) ?? []
  return tokens.map((token) =>
    (token.startsWith("'") && token.endsWith("'")) || (token.startsWith('"') && token.endsWith('"'))
      ? token.slice(1, -1)
      : token,
  )
}

function baseName(token: string): string {
  return token.split("/").pop() ?? token
}

function commandIndex(tokens: string[]): number {
  let i = 0
  while (i < tokens.length) {
    const token = tokens[i]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      i++
      continue
    }
    const name = baseName(token)
    if (name === "sudo" || name === "doas") {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (/^-(?:u|g|C|h|p|r|t|U|T)$/.test(tokens[i])) i += 2
        else i++
      }
      continue
    }
    if (["env", "command", "exec", "nohup", "time", "nice"].includes(name)) {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) i++
      if (name === "env") {
        while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) i++
      }
      continue
    }
    return i
  }
  return -1
}

function isDenyRmTarget(raw: string): boolean {
  if (raw === "/" || raw === "/*" || raw === "/.") return true
  const t = raw.replace(/\/+$/, "") || "/"
  if (
    t === "~" ||
    t === "~/*" ||
    t === "$HOME" ||
    t === "$HOME/*" ||
    t === "${HOME}" ||
    t === "${HOME}/*"
  ) {
    return true
  }
  for (const dir of SYSTEM_DIRS) {
    if (t === dir || t === `${dir}/*`) return true
  }
  return /^\/home\/[^/]+\/?$/.test(raw) || /^\/home\/[^/]+\/\*$/.test(raw)
}

function isAskRmTarget(raw: string, recursive: boolean): boolean {
  const t = raw.replace(/\/+$/, "") || "/"
  if (raw === "*" || raw === "./*" || t === "." || t === "..") return true
  if (t === ".git" || t.endsWith("/.git")) return recursive
  if (t === "node_modules" || t.endsWith("/node_modules")) return recursive
  return t === "package.json" || t === "package-lock.json"
}

function isDevicePath(raw: string): boolean {
  const candidate = raw.includes("=") ? raw.slice(raw.indexOf("=") + 1) : raw
  return /^\/dev\/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|disk\d|md\d|loop\d)/.test(candidate)
}

function segmentCheck(segment: string): Match | null {
  const tokens = tokenize(segment)
  const idx = commandIndex(tokens)
  if (idx < 0 || idx >= tokens.length) return null
  const name = baseName(tokens[idx])
  const rest = tokens.slice(idx + 1)

  if (name === "rm") {
    const flags = rest.filter((token) => token.startsWith("-") && token !== "-")
    const targets = rest.filter((token) => !token.startsWith("-") || token === "-")
    const recursive = flags.some((flag) => flag === "--recursive" || /^-[a-zA-Z]*[rR]/.test(flag))
    for (const target of targets) {
      if (isDenyRmTarget(target)) {
        return { effect: "deny", category: "filesystem", label: `rm on critical path (${target})`, source: "builtin" }
      }
    }
    for (const target of targets) {
      if (isAskRmTarget(target, recursive)) {
        return { effect: "ask", category: "filesystem", label: `rm on ${target}`, source: "builtin" }
      }
    }
    return null
  }

  if (name === "dd" || name === "shred" || name === "wipefs") {
    if (rest.some(isDevicePath)) {
      return { effect: "deny", category: "filesystem", label: `${name} on a block device`, source: "builtin" }
    }
    return null
  }

  if (name === "mkfs" || name.startsWith("mkfs.")) {
    if (rest.some(isDevicePath)) {
      return { effect: "deny", category: "filesystem", label: `${name} on a block device`, source: "builtin" }
    }
    return null
  }

  if (["shutdown", "reboot", "poweroff", "halt"].includes(name)) {
    return { effect: "ask", category: "system", label: name, source: "builtin" }
  }

  return null
}

function matchPatterns(command: string, category: string, effect: Effect, rules: PatternRule[]): Match | null {
  for (const rule of rules) {
    if (rule.re.test(command)) return { effect, category, label: rule.label, source: "builtin" }
  }
  return null
}

export function builtinCheck(command: string): Match | null {
  const text = command.trim()
  if (!text) return null

  let ask: Match | null = null
  const consider = (match: Match | null): Match | null => {
    if (!match) return null
    if (match.effect === "deny") return match
    ask ??= match
    return null
  }

  for (const segment of splitSegments(text)) {
    const denied = consider(segmentCheck(segment))
    if (denied) return denied
  }

  const groups: Array<[string, Effect, PatternRule[]]> = [
    ["database", "deny", SQL_DENY],
    ["database", "ask", SQL_ASK],
    ["git", "ask", GIT_ASK],
    ["system", "ask", SYSTEM_ASK],
    ["container", "ask", CONTAINER_ASK],
    ["network", "ask", NETWORK_ASK],
    ["redirect", "ask", REDIRECT_ASK],
    ["filesystem", "deny", DEVICE_REDIRECT_DENY],
  ]
  for (const [category, effect, rules] of groups) {
    const denied = consider(matchPatterns(text, category, effect, rules))
    if (denied) return denied
  }

  return ask
}

export interface BuiltinSummary {
  effect: Effect
  category: string
  label: string
  pattern?: string
}

export function builtinSummaries(): BuiltinSummary[] {
  const out: BuiltinSummary[] = []
  const groups: Array<[string, Effect, PatternRule[]]> = [
    ["database", "deny", SQL_DENY],
    ["database", "ask", SQL_ASK],
    ["git", "ask", GIT_ASK],
    ["system", "ask", SYSTEM_ASK],
    ["container", "ask", CONTAINER_ASK],
    ["network", "ask", NETWORK_ASK],
    ["redirect", "ask", REDIRECT_ASK],
    ["filesystem", "deny", DEVICE_REDIRECT_DENY],
  ]
  for (const [category, effect, rules] of groups) {
    for (const rule of rules) {
      out.push({ effect, category, label: rule.label, pattern: rule.re.source })
    }
  }
  out.push(
    { effect: "deny", category: "filesystem", label: "rm on critical paths (/, ~, /etc, /usr, /var, /home/<user>, …)" },
    { effect: "ask", category: "filesystem", label: "rm on *, ., .git, node_modules, package.json" },
    { effect: "deny", category: "filesystem", label: "dd/shred/wipefs/mkfs on a block device" },
    { effect: "ask", category: "system", label: "shutdown / reboot / poweroff / halt" },
  )
  return out
}

export function checkCommand(command: string, user?: UserRules): Match | null {
  const rules = user ?? emptyRules()
  if (rules.allow.some((re) => re.test(command))) return null
  for (const re of rules.deny) {
    if (re.test(command)) return { effect: "deny", category: "user", label: `user rule: ${re.source}`, source: "user" }
  }
  const builtin = builtinCheck(command)
  if (builtin?.effect === "deny") return builtin
  for (const re of rules.ask) {
    if (re.test(command)) return { effect: "ask", category: "user", label: `user rule: ${re.source}`, source: "user" }
  }
  return builtin
}
