import { Decision, RequestContext, ToolCall, ToolDescriptor, ToolOutcome } from "./types.js";

export interface Middleware {
  readonly name: string;
  filterTools?(context: RequestContext, tools: ToolDescriptor[]): ToolDescriptor[];
  authorize?(context: RequestContext, call: ToolCall): Decision;
  record?(context: RequestContext, call: ToolCall, outcome: ToolOutcome): void;
}
