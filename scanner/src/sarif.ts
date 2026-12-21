/**
 * Minimal SARIF 2.1.0 ingestion.
 *
 * Severity mapping (assumption, verify against real scanner output):
 *   1. explicit per-rule override (ParseOptions.severityOverrides)
 *   2. numeric "security-severity" property on the result, then on the rule
 *      (GitHub convention, 0-10): >=9 critical, >=7 high, >=4 medium, else low
 *   3. SARIF level: error -> high, warning -> medium, note -> low
 *      (level "none" means "not a problem" and is skipped)
 *   Level defaults to the rule's defaultConfiguration.level, then to "warning"
 *   (the SARIF default).
 */

export type Severity = "critical" | "high" | "medium" | "low";
export type Reachability = "reachable" | "unreachable" | "unknown";

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  file?: string;
  startLine?: number;
  /** Filled in by the reachability analysis; "unknown" until then. */
  reachability: Reachability;
  /** Why the analysis reached its verdict (entry point, call path, or reason it is unknown). */
  reachabilityNote?: string;
}

export interface ParsedSarif {
  /** "name@version" (or just "name") for each run's tool driver, in order. */
  tools: string[];
  findings: Finding[];
}

export interface ParseOptions {
  /** Force a severity for specific rule ids. Highest priority. */
  severityOverrides?: Record<string, Severity>;
  /** Removed from the start of file paths so reports hash the same on any machine. */
  stripPrefix?: string;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

function scoreToSeverity(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function parseScore(v: unknown): number | undefined {
  const n = typeof v === "number" ? v : typeof v === "string" ? Number(v) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : undefined;
}

function levelToSeverity(level: string): Severity | null {
  switch (level) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    case "note":
      return "low";
    default:
      return null; // "none" or unknown: not a finding
  }
}

/** Normalize a SARIF artifact URI into a stable relative-ish path. */
export function normalizeUri(uri: string, stripPrefix?: string): string {
  let p = uri.replace(/\\/g, "/");
  if (p.startsWith("file://")) {
    p = p.slice("file://".length); // "file:///home/x" -> "/home/x"; "file:///C:/x" -> "/C:/x"
    if (/^\/[A-Za-z]:\//.test(p)) p = p.slice(1); // Windows drive: "/C:/x" -> "C:/x"
  }
  if (stripPrefix) {
    const prefix = stripPrefix.replace(/\\/g, "/");
    if (p.startsWith(prefix)) p = p.slice(prefix.length);
  }
  return p;
}

export function parseSarif(input: string | unknown, options: ParseOptions = {}): ParsedSarif {
  let doc: unknown = input;
  if (typeof input === "string") {
    try {
      doc = JSON.parse(input);
    } catch {
      throw new Error("Input is not valid JSON");
    }
  }
  if (!isObj(doc)) throw new Error("Not a SARIF document: expected a JSON object");
  if (doc["version"] !== "2.1.0") {
    throw new Error(`Unsupported SARIF version: ${String(doc["version"])} (expected 2.1.0)`);
  }
  if (!Array.isArray(doc["runs"])) throw new Error("Not a SARIF document: missing runs array");

  const tools: string[] = [];
  const findings: Finding[] = [];

  for (const run of doc["runs"]) {
    if (!isObj(run)) continue;
    const tool = isObj(run["tool"]) ? run["tool"] : {};
    const driver = isObj(tool["driver"]) ? tool["driver"] : {};
    const name = str(driver["name"]) ?? "unknown-tool";
    const version = str(driver["version"]) ?? str(driver["semanticVersion"]);
    tools.push(version ? `${name}@${version}` : name);

    const rules = new Map<string, Obj>();
    if (Array.isArray(driver["rules"])) {
      for (const r of driver["rules"]) {
        if (isObj(r) && str(r["id"])) rules.set(r["id"] as string, r);
      }
    }

    if (!Array.isArray(run["results"])) continue;
    for (const result of run["results"]) {
      if (!isObj(result)) continue;

      const ruleRef = isObj(result["rule"]) ? result["rule"] : undefined;
      const ruleId = str(result["ruleId"]) ?? (ruleRef ? str(ruleRef["id"]) : undefined) ?? "unknown-rule";
      const rule = rules.get(ruleId);
      const resultProps = isObj(result["properties"]) ? result["properties"] : {};
      const ruleProps = rule && isObj(rule["properties"]) ? rule["properties"] : {};
      const defaultCfg = rule && isObj(rule["defaultConfiguration"]) ? rule["defaultConfiguration"] : {};

      const level = str(result["level"]) ?? str(defaultCfg["level"]) ?? "warning";
      const score = parseScore(resultProps["security-severity"]) ?? parseScore(ruleProps["security-severity"]);

      let severity: Severity | null;
      const override = options.severityOverrides?.[ruleId];
      if (override) severity = override;
      else if (score !== undefined) severity = scoreToSeverity(score);
      else severity = levelToSeverity(level);
      if (severity === null) continue;

      const msg = isObj(result["message"]) ? result["message"] : {};
      const message = str(msg["text"]) ?? str(msg["markdown"]) ?? "";

      let file: string | undefined;
      let startLine: number | undefined;
      const locations = result["locations"];
      if (Array.isArray(locations) && isObj(locations[0])) {
        const phys = isObj(locations[0]["physicalLocation"]) ? locations[0]["physicalLocation"] : {};
        const art = isObj(phys["artifactLocation"]) ? phys["artifactLocation"] : {};
        const uri = str(art["uri"]);
        if (uri) file = normalizeUri(uri, options.stripPrefix);
        const region = isObj(phys["region"]) ? phys["region"] : {};
        const line = region["startLine"];
        if (typeof line === "number" && Number.isInteger(line) && line > 0) startLine = line;
      }

      const finding: Finding = { ruleId, severity, message, reachability: "unknown" };
      if (file !== undefined) finding.file = file;
      if (startLine !== undefined) finding.startLine = startLine;
      findings.push(finding);
    }
  }

  return { tools, findings };
}
