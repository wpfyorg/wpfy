// Feature contract: observability. Mirrors src/wpfy/agent_features/observability.py.
const ACTION_ENUM = ["logs", "metrics", "diagnostics"];
const SERVICE_ENUM = ["app", "db", "redis", "sftp", "web"];

const PARAMS_SCHEMA = {
  type: "object",
  fields: {
    action: { type: "string", enum: ACTION_ENUM },
    service: { type: "string", enum: SERVICE_ENUM },
    lines: { type: "integer", min: 1, max: 200 },
  },
  required: ["action"],
};

const RESULT_SCHEMA = {
  type: "object",
  fields: {
    domain: { type: "string", min: 1, max: 253 },
    action: { type: "string", enum: ACTION_ENUM },
    lines: {
      type: "array",
      items: { type: "string", max: 300 },
      max: 200,
    },
    samples: {
      type: "array",
      items: {
        type: "object",
        fields: {
          scope: { type: "string", max: 128 },
          cpu_percent: { type: "number" },
          memory_bytes: { type: "integer", min: 0, max: 10 ** 15 },
          sampled_at: { type: "integer" },
        },
        required: ["scope", "cpu_percent", "memory_bytes", "sampled_at"],
      },
      max: 100,
    },
    checks: {
      type: "array",
      items: {
        type: "object",
        fields: {
          name: { type: "string", max: 80 },
          ok: { type: "boolean" },
          detail: { type: "string", max: 200 },
        },
        required: ["name", "ok", "detail"],
      },
      max: 50,
    },
  },
  required: ["domain", "action", "lines", "samples", "checks"],
};

export const OPERATIONS = {
  "observability.read": {
    params: PARAMS_SCHEMA,
    result: RESULT_SCHEMA,
    domainRequired: true,
    destructive: false,
    label: "Read logs, metrics, and diagnostics",
  },
};
