import { AuditRule } from "../types.js";
import { electronRules } from "./electron.js";
import { mcpRules } from "./mcp.js";
import { crossLayerRules } from "./crossLayer.js";
import { configRules } from "./config.js";

export const ALL_RULES: AuditRule[] = [
  ...electronRules,
  ...mcpRules,
  ...crossLayerRules,
  ...configRules
];

export { electronRules, mcpRules, crossLayerRules, configRules };
