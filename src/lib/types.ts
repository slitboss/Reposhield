export type ScanType = "auto" | "url" | "code" | "message";

export type Severity = "critical" | "high" | "medium" | "low";

export interface ThreatIndicator {
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  matchedSnippet?: string;
}

export interface ScanResult {
  riskScore: number;
  verdict: string;
  detectedType: string;
  summary: string;
  indicators: ThreatIndicator[];
  remediation: string[];
  isDemoFallback: boolean;
  analysisEngine?: string;
  scanDurationMs?: number;
}

export interface ScanHistoryItem {
  id: string;
  timestamp: string;
  inputPreview: string;
  fullInput: string;
  scanType: ScanType;
  result: ScanResult;
}

export interface SamplePreset {
  id: string;
  label: string;
  badge: string;
  emoji: string;
  scanType: ScanType;
  description: string;
  payload: string;
}

export interface EngineStatusResponse {
  status: "ready";
  mode: "ai" | "demo";
  provider: string;
}
