import { ToolDescriptor } from "../core/types.js";

export type RiskLevel = "low" | "medium" | "high";

export interface ThreatFinding {
  rule: string;
  level: RiskLevel;
  detail: string;
}

export interface RiskVerdict {
  level: RiskLevel;
  findings: ThreatFinding[];
}

export interface ThreatRule {
  name: string;
  scan(tool: ToolDescriptor): ThreatFinding | null;
}

const ORDER: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2 };

export class ThreatScanner {
  constructor(private readonly rules: ThreatRule[]) {}

  scan(tool: ToolDescriptor): RiskVerdict {
    const findings = this.rules
      .map((rule) => rule.scan(tool))
      .filter((finding): finding is ThreatFinding => finding !== null);

    const level = findings.reduce<RiskLevel>(
      (highest, finding) => (ORDER[finding.level] > ORDER[highest] ? finding.level : highest),
      "low",
    );

    return { level, findings };
  }
}
