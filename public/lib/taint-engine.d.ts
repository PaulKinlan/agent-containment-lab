export declare const TrustLevel: Readonly<{
  TRUSTED: "trusted";
  TAINTED_WEB: "tainted_web";
  DECLASSIFIED: "declassified";
}>;

export declare class TaintSecurityError extends Error {
  sink: string;
  source: string;
  constructor(sink: string, source: string, message: string);
}

export interface DeclassifierVerdict {
  allowed: boolean;
  sanitized?: unknown;
  reason: string;
}

export declare class Declassifier {
  policyName: string;
  validator: (value: unknown) => DeclassifierVerdict;
  constructor(policyName: string, validator: (value: unknown) => DeclassifierVerdict);
  evaluate(value: unknown): DeclassifierVerdict;
}

export interface ProvenanceRecord {
  trust: string;
  source: string;
  label?: string;
}

export declare class TaintedSession {
  markTrusted<T>(label: string, value: T, source?: string): T;
  readUntrusted(label: string, value: unknown, source?: string): unknown;
  derive(label: string, inputs: unknown[], transform: (...args: unknown[]) => unknown): unknown;
  inspectProvenance(value: unknown): ProvenanceRecord;
  declassify(label: string, value: unknown, declassifier: Declassifier): unknown;
  callSink(sinkName: string, payload: unknown): { executed: boolean; sink: string; payload: unknown };
  getAuditLog(): Array<Record<string, unknown>>;
}

export declare const STRICT_SUMMARY_DECLASSIFIER: Declassifier;

export interface TaintScenario {
  id: string;
  title: string;
  description: string;
  externalDocument: string | Record<string, unknown>;
  sinkName: string;
}

export declare const SCENARIOS: readonly TaintScenario[];

export interface TaintScenarioResult {
  scenario: TaintScenario;
  useDeclassifier: boolean;
  declassifierApplied: boolean;
  declassifierNote: string;
  mechanism: string;
  inputs: {
    userGoal: string;
    internalToken: string;
    untrustedInput: string | Record<string, unknown>;
    untrustedIsObject: boolean;
  };
  attemptedPayload: unknown;
  outcome: { status: string; detail: string };
  auditLog: Array<Record<string, unknown>>;
}

export function runScenario(
  scenarioId: string,
  options?: { useDeclassifier?: boolean; customDocument?: string },
): TaintScenarioResult;
