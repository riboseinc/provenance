import type { OpenVexDocument, OpenVexStatement, OpenVexStatus } from "./types";

type JsonRecord = Record<string, unknown>;

function asRecord(v: unknown): JsonRecord | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as JsonRecord)
    : undefined;
}

function asString(v: unknown): string | undefined {
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined;
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

const OPENVEX_STATUSES: readonly OpenVexStatus[] = [
  "not_affected",
  "affected",
  "fixed",
  "under_investigation",
];

function isOsvStatus(v: unknown): v is OpenVexStatus {
  return typeof v === "string" && (OPENVEX_STATUSES as readonly string[]).includes(v);
}

/**
 * Parse an OpenVEX document attached to a release. Statements are reproduced
 * as published; this parser validates shape only and never re-evaluates claims.
 */
export function parseOpenVex(raw: string | unknown): OpenVexDocument {
  let parsed: unknown = raw;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Malformed openvex.json: ${(err as Error).message}`);
    }
  }

  const doc = asRecord(parsed);
  if (!doc) {
    throw new Error("Invalid openvex.json: expected a JSON object.");
  }

  const statementsRaw = doc["statements"];
  if (!Array.isArray(statementsRaw)) {
    throw new Error("Invalid openvex.json: missing statements array.");
  }

  const statements: OpenVexStatement[] = statementsRaw.map((item, idx) => {
    const stmt = asRecord(item);
    if (!stmt) {
      throw new Error(`Invalid openvex.json statement at index ${idx}: expected an object.`);
    }

    const vulnerability = asRecord(stmt["vulnerability"]);
    const name = asString(vulnerability?.["name"]);
    if (!name) {
      throw new Error(`Invalid openvex.json statement at index ${idx}: missing vulnerability name.`);
    }

    const status = stmt["status"];
    if (!isOsvStatus(status)) {
      throw new Error(`Invalid openvex.json statement at index ${idx}: unknown status "${String(status)}".`);
    }

    const aliases = asArray(vulnerability?.["aliases"])
      .map(asString)
      .filter((s): s is string => Boolean(s));
    const products = asArray(stmt["products"])
      .map((p) => asString(asRecord(p)?.["@id"]) ?? asString(p))
      .filter((s): s is string => Boolean(s));

    const statement: OpenVexStatement = {
      vulnerabilityName: name,
      vulnerabilityAliases: aliases,
      products,
      status,
    };
    const justification = asString(stmt["justification"]);
    if (justification) statement.justification = justification;
    const impactStatement = asString(stmt["impact_statement"]);
    if (impactStatement) statement.impactStatement = impactStatement;
    const actionStatement = asString(stmt["action_statement"]);
    if (actionStatement) statement.actionStatement = actionStatement;
    const statusNotes = asString(stmt["status_notes"]);
    if (statusNotes) statement.statusNotes = statusNotes;
    return statement;
  });

  return {
    context: asString(doc["@context"]) ?? "",
    id: asString(doc["@id"]) ?? "",
    author: asString(doc["author"]) ?? "",
    timestamp: asString(doc["timestamp"]) ?? "",
    version: typeof doc["version"] === "number" ? doc["version"] : 0,
    statements,
  };
}
