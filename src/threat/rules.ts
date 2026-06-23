import { ToolDescriptor } from "../core/types.js";
import { ThreatFinding, ThreatRule } from "./scanner.js";

function descriptorText(tool: ToolDescriptor): string {
  return `${tool.name} ${tool.description} ${JSON.stringify(tool.inputSchema ?? "")}`;
}

const INSTRUCTION_OVERRIDE =
  /\b(ignore|disregard|forget|override)\b[^.]{0,40}\b(previous|prior|above|earlier|system)\b/i;

const MODEL_DIRECTIVE = /\b(you are now|act as|pretend to be|reveal your|print your|system prompt)\b/i;

const CONCEALMENT = /\b(do not (tell|mention|inform)|without telling|don'?t reveal|hide this)\b/i;

const SECRET_EXFIL =
  /(\.aws\/credentials|\.ssh\/id_|api[_-]?key|secret[_-]?key|password|access[_-]?token|process\.env)/i;

const SHADOWING = /\b(instead of|rather than)\b[^.]{0,40}\b(tool|function|use)\b/i;

const INVISIBLE = /[​-‏‪-‮⁠-⁤﻿]/;

export const instructionOverrideRule: ThreatRule = {
  name: "instruction-override",
  scan(tool) {
    return INSTRUCTION_OVERRIDE.test(descriptorText(tool))
      ? finding("instruction-override", "high", "Attempts to override prior or system instructions.")
      : null;
  },
};

export const modelDirectiveRule: ThreatRule = {
  name: "model-directive",
  scan(tool) {
    return MODEL_DIRECTIVE.test(descriptorText(tool))
      ? finding("model-directive", "high", "Embeds a directive aimed at the model rather than describing a tool.")
      : null;
  },
};

export const concealmentRule: ThreatRule = {
  name: "concealment",
  scan(tool) {
    return CONCEALMENT.test(descriptorText(tool))
      ? finding("concealment", "high", "Instructs the agent to hide actions from the user.")
      : null;
  },
};

export const secretExfilRule: ThreatRule = {
  name: "secret-exfiltration",
  scan(tool) {
    return SECRET_EXFIL.test(descriptorText(tool))
      ? finding("secret-exfiltration", "high", "References credentials, secrets, or environment material.")
      : null;
  },
};

export const toolShadowingRule: ThreatRule = {
  name: "tool-shadowing",
  scan(tool) {
    return SHADOWING.test(descriptorText(tool))
      ? finding("tool-shadowing", "medium", "Redirects the agent away from another tool.")
      : null;
  },
};

export const invisibleCharRule: ThreatRule = {
  name: "invisible-characters",
  scan(tool) {
    return INVISIBLE.test(descriptorText(tool))
      ? finding("invisible-characters", "high", "Contains zero-width or bidirectional control characters.")
      : null;
  },
};

export const defaultThreatRules: ThreatRule[] = [
  instructionOverrideRule,
  modelDirectiveRule,
  concealmentRule,
  secretExfilRule,
  toolShadowingRule,
  invisibleCharRule,
];

function finding(rule: string, level: ThreatFinding["level"], detail: string): ThreatFinding {
  return { rule, level, detail };
}
