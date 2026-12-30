/**
 * Unit tests for a rule's model globs (src/util/model-globs.ts): validation
 * and canonicalization at the write boundary, reading a stored value back,
 * and the wildcard matcher.
 */

import { describe, it, expect } from "vitest";
import {
  InvalidModelGlobError,
  MAX_MODEL_GLOBS,
  MAX_MODEL_GLOB_LENGTH,
  modelGlobMatches,
  modelMatchesAny,
  normalizeModelGlobs,
  parseStoredModelGlobs,
} from "../src/util/model-globs.js";

describe("normalizeModelGlobs", () => {
  it("treats null and undefined as no model condition", () => {
    expect(normalizeModelGlobs(null)).toBeNull();
    expect(normalizeModelGlobs(undefined)).toBeNull();
  });

  it("trims, lowercases, collapses star runs and drops duplicates", () => {
    expect(normalizeModelGlobs([" Gemini-*-Flash* ", "gemini-*-flash*", "claude-fable-**", "*"])).toEqual([
      "gemini-*-flash*",
      "claude-fable-*",
      "*",
    ]);
  });

  it("accepts the characters vendor model ids are made of", () => {
    expect(
      normalizeModelGlobs([
        "anthropic/claude-sonnet-4.5",
        "meta-llama/llama-3.3-70b-instruct:free",
        "ft:gpt-4o-mini:org::id",
        "model_v2@001",
        "a+b",
      ]),
    ).toHaveLength(5);
  });

  it("rejects a non-array", () => {
    for (const bad of ["gemini-*", 5, {}, true]) {
      expect(() => normalizeModelGlobs(bad)).toThrow(InvalidModelGlobError);
      expect(() => normalizeModelGlobs(bad)).toThrow(/must be an array/);
    }
  });

  it("rejects an empty list rather than reading it as no condition", () => {
    expect(() => normalizeModelGlobs([])).toThrow(/must not be empty/);
  });

  it("rejects empty and whitespace-only entries", () => {
    expect(() => normalizeModelGlobs(["gemini-*", ""])).toThrow(/empty glob/);
    expect(() => normalizeModelGlobs(["   "])).toThrow(/empty glob/);
  });

  it("rejects non-string entries, naming the type", () => {
    expect(() => normalizeModelGlobs(["a", 5])).toThrow(/received number/);
    expect(() => normalizeModelGlobs([null])).toThrow(/received null/);
  });

  it("rejects characters outside the allowed set", () => {
    for (const bad of ["gemini flash", "claude?", "a,b", "gpt-[45]", "x\ny", "mödel", "a\\b", '"x"']) {
      expect(() => normalizeModelGlobs([bad])).toThrow(/invalid model glob/);
    }
  });

  it("bounds the number of globs and the length of each", () => {
    const many = Array.from({ length: MAX_MODEL_GLOBS + 1 }, (_, i) => `m-${i}`);
    expect(() => normalizeModelGlobs(many)).toThrow(/at most 32/);
    expect(normalizeModelGlobs(many.slice(1))).toHaveLength(MAX_MODEL_GLOBS);
    expect(() => normalizeModelGlobs(["a".repeat(MAX_MODEL_GLOB_LENGTH + 1)])).toThrow(/longer than 128/);
    expect(normalizeModelGlobs(["a".repeat(MAX_MODEL_GLOB_LENGTH)])).toHaveLength(1);
  });

  it("names the error class", () => {
    try {
      normalizeModelGlobs("x");
      expect.unreachable();
    } catch (err) {
      expect((err as Error).name).toBe("InvalidModelGlobError");
    }
  });
});

describe("parseStoredModelGlobs", () => {
  it("reads NULL as no condition and a stored list back unchanged", () => {
    expect(parseStoredModelGlobs(null)).toBeNull();
    expect(parseStoredModelGlobs(undefined)).toBeNull();
    expect(parseStoredModelGlobs('["gemini-*-flash*","claude-fable-*"]')).toEqual(["gemini-*-flash*", "claude-fable-*"]);
  });

  it("reads anything unusable as the empty list, never as no condition", () => {
    for (const bad of ["not json", "[]", '"gemini-*"', '["ok", 5]', '["has space"]', "null", "{}"]) {
      expect(parseStoredModelGlobs(bad)).toEqual([]);
    }
  });
});

describe("modelGlobMatches", () => {
  it("matches the whole name, case-insensitively", () => {
    expect(modelGlobMatches("gemini-2.5-flash", "gemini-2.5-flash")).toBe(true);
    expect(modelGlobMatches("gemini-2.5-flash", "Gemini-2.5-FLASH")).toBe(true);
    expect(modelGlobMatches("GEMINI-*", "gemini-2.5-pro")).toBe(true);
    expect(modelGlobMatches("gemini-2.5-flash", "gemini-2.5-flash-lite")).toBe(false);
    expect(modelGlobMatches("gemini-2.5-flash", "x-gemini-2.5-flash")).toBe(false);
  });

  it("lets * match any run of characters, including none, dots, slashes and colons", () => {
    expect(modelGlobMatches("gemini-*-flash*", "gemini-2.5-flash")).toBe(true);
    expect(modelGlobMatches("gemini-*-flash*", "gemini-2.5-flash-lite")).toBe(true);
    expect(modelGlobMatches("gemini-*-flash*", "gemini-3-flash-preview")).toBe(true);
    expect(modelGlobMatches("gemini-*-flash*", "gemini-2.5-pro")).toBe(false);
    expect(modelGlobMatches("gemini-*-flash*", "gemini-flash")).toBe(false);
    expect(modelGlobMatches("claude-fable-*", "claude-fable-5")).toBe(true);
    expect(modelGlobMatches("claude-fable-*", "claude-fable-")).toBe(true);
    expect(modelGlobMatches("claude-fable-*", "claude-opus-5")).toBe(false);
    expect(modelGlobMatches("anthropic/*", "anthropic/claude-sonnet-4.5:beta")).toBe(true);
    expect(modelGlobMatches("*", "anything/at:all")).toBe(true);
    expect(modelGlobMatches("*", "")).toBe(true);
    expect(modelGlobMatches("*-mini", "gpt-5-mini")).toBe(true);
    expect(modelGlobMatches("*-mini", "gpt-5-mini-x")).toBe(false);
    expect(modelGlobMatches("a*b*c", "a-b-b-c")).toBe(true);
    expect(modelGlobMatches("a*b*c", "a-b-b")).toBe(false);
  });

  it("treats regex metacharacters literally", () => {
    expect(modelGlobMatches("gpt-4.1", "gpt-4x1")).toBe(false);
    expect(modelGlobMatches("a+b", "aab")).toBe(false);
    expect(modelGlobMatches("a+b", "a+b")).toBe(true);
  });

  it("stays fast on a glob with many stars against a long non-matching name", () => {
    const glob = "a*".repeat(60) + "z";
    const started = Date.now();
    expect(modelGlobMatches(glob, "a".repeat(256))).toBe(false);
    expect(Date.now() - started).toBeLessThan(500);
  });
});

describe("modelMatchesAny", () => {
  it("is true when one glob matches and false for an empty list", () => {
    expect(modelMatchesAny(["gpt-*", "gemini-*-flash*"], "gemini-2.5-flash")).toBe(true);
    expect(modelMatchesAny(["gpt-*", "gemini-*-flash*"], "gemini-2.5-pro")).toBe(false);
    expect(modelMatchesAny([], "gemini-2.5-flash")).toBe(false);
  });
});
