import { AuditRule } from "../types.js";
import { electronRules } from "./electron.js";
import { mcpRules } from "./mcp.js";
import { crossLayerRules } from "./crossLayer.js";
import { configRules } from "./config.js";
import { agentSupplyChainRules } from "./agentSupplyChain.js";
import { tauriRules } from "./tauri.js";
import { taintRules } from "../taint.js";

export const ALL_RULES: AuditRule[] = [
  ...electronRules,
  ...mcpRules,
  ...crossLayerRules,
  ...configRules,
  ...tauriRules,
  ...agentSupplyChainRules,
  ...taintRules
];

export { electronRules, mcpRules, crossLayerRules, configRules, tauriRules, agentSupplyChainRules, taintRules };
