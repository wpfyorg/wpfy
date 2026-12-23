// Feature contract: WordPress management via fixed allowlisted WP-CLI actions.
import { CONFIRMATION_MAX, requireActionConfirmation, validate } from '../contract.mjs';
export const ACTIONS = ["info", "plugin_list", "plugin_update", "theme_list", "cache_flush", "cron_list", "user_list"];
export const PLUGIN_PATTERN = "^[a-z0-9][a-z0-9._-]*$";

export const OPERATIONS = {
  "wordpress.manage": {
    params: {
      type: "object",
      fields: {
        action: { type: "string", enum: [...ACTIONS] },
        plugin: { type: "string", min: 1, max: 100, pattern: PLUGIN_PATTERN },
        confirm: { type: "string", max: CONFIRMATION_MAX },
      },
      required: ["action"],
    },
    result: {
      type: "object",
      fields: {
        domain: { type: "string", min: 1, max: 253 },
        action: { type: "string", enum: [...ACTIONS] },
        message: { type: "string", max: 2000, multiline: true },
        items: {
          type: "array",
          items: { type: "string", max: 200 },
          max: 200,
        },
      },
      required: ["domain", "action", "message", "items"],
    },
    domainRequired: true,
    destructive: false,
    label: "WordPress management",
  },
};

export function wpArgs(action, plugin) {
  switch (action) {
    case "info": return ["core", "version"];
    case "plugin_list": return ["plugin", "list", "--format=json"];
    case "plugin_update":
      if (typeof plugin !== "string" || !new RegExp(`^(?:${PLUGIN_PATTERN})$`).test(plugin)) return null;
      return ["plugin", "update", plugin];
    case "theme_list": return ["theme", "list", "--format=json"];
    case "cache_flush": return ["cache", "flush"];
    case "cron_list": return ["cron", "event", "list", "--format=json"];
    case "user_list": return ["user", "list", "--format=json", "--fields=ID,user_login,display_name,roles"];
    default: return null;
  }
}

export function validateWordpressParams(params, domain) {
  validate(OPERATIONS["wordpress.manage"].params, params, "params");
  if (params.action === "plugin_update" && (typeof params.plugin !== "string" || !params.plugin)) {
    throw new Error("params.plugin: required for plugin_update");
  }
  if (params.action === "plugin_update" || params.action === "cache_flush") {
    requireActionConfirmation(params, params.action, domain);
  }
  return params;
}
