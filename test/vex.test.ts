import { describe, expect, it } from "vitest";
import { parseOpenVex } from "../src/kernel/vex";
import { SAMPLE_OPENVEX } from "./fixtures";

describe("kernel/vex", () => {
  it("parses an OpenVEX document into normalized statements", () => {
    const doc = parseOpenVex(SAMPLE_OPENVEX);
    expect(doc.context).toBe("https://openvex.dev/ns/v0.2.0");
    expect(doc.author).toBe("Acme Software Foundation");
    expect(doc.timestamp).toBe("2026-11-20T12:00:00Z");
    expect(doc.statements).toHaveLength(2);

    const first = doc.statements[0]!;
    expect(first.vulnerabilityName).toBe("CVE-2026-12345");
    expect(first.vulnerabilityAliases).toEqual(["GHSA-xxxx-yyyy-zzzz"]);
    expect(first.status).toBe("not_affected");
    expect(first.justification).toBe("component_not_present");
    expect(first.products).toEqual(["pkg:generic/acme/widget@1.2.3"]);
    expect(first.statusNotes).toContain("development-only dependency");

    const second = doc.statements[1]!;
    expect(second.status).toBe("under_investigation");
    expect(second.statusNotes).toContain("Reachability analysis");
  });

  it("accepts an empty statement set and JSON-string input", () => {
    const empty = parseOpenVex(JSON.stringify({ ...SAMPLE_OPENVEX, statements: [] }));
    expect(empty.statements).toEqual([]);
  });

  it("fails closed on malformed or unknown-status documents", () => {
    expect(() => parseOpenVex("{not-json")).toThrow(/Malformed openvex\.json/);
    expect(() => parseOpenVex({ statements: {} })).toThrow(/missing statements array/);
    expect(() =>
      parseOpenVex({ statements: [{ vulnerability: { name: "CVE-1" }, status: "maybe" }] }),
    ).toThrow(/unknown status/);
    expect(() => parseOpenVex({ statements: [{ status: "affected" }] })).toThrow(
      /missing vulnerability name/,
    );
    expect(() => parseOpenVex("[]")).toThrow(/expected a JSON object/);
  });
});
