import { Rpc } from "@opencode/plugin/rpc"

const stringArray = { type: "array", items: { type: "string" } } as const
const emptyObject = {
  type: "object",
  properties: {},
  required: [] as string[],
  additionalProperties: false,
} as const

export const DestructiveGuardrailsRpc = Rpc.define({
  id: "opencode-destructive-guardrails",
  methods: {
    config: {
      input: emptyObject,
      output: {
        type: "object",
        properties: {
          path: { type: "string" },
          enabled: { type: "boolean" },
          allow: stringArray,
          ask: stringArray,
          deny: stringArray,
          errors: stringArray,
          builtins: {
            type: "array",
            items: {
              type: "object",
              properties: {
                effect: { type: "string" },
                category: { type: "string" },
                label: { type: "string" },
                pattern: { type: "string" },
              },
              required: ["effect", "category", "label"],
              additionalProperties: false,
            },
          },
        },
        required: ["path", "enabled", "allow", "ask", "deny", "errors", "builtins"],
        additionalProperties: false,
      },
    },
    save: {
      input: {
        type: "object",
        properties: {
          enabled: { type: "boolean" },
          allow: stringArray,
          ask: stringArray,
          deny: stringArray,
        },
        required: ["enabled", "allow", "ask", "deny"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          ok: { type: "boolean" },
          error: { type: "string" },
        },
        required: ["ok"],
        additionalProperties: false,
      },
    },
  },
  events: {
    blocked: {
      schema: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          command: { type: "string" },
          message: { type: "string" },
          effect: { type: "string" },
        },
        required: ["sessionID", "command", "message", "effect"],
        additionalProperties: false,
      },
    },
  },
})
