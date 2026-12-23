import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const {
  formatDurationSecs,
  formatDurationMs,
  parseDurationSecs,
  parseDurationMs,
} = require("../../ui/duration.js");

describe("CLDR narrow duration formatter", () => {
  it("formats seconds into CLDR narrow fixed-length units", () => {
    assert.equal(formatDurationSecs(0), "0s");
    assert.equal(formatDurationSecs(2), "2s");
    assert.equal(formatDurationSecs(60), "1m");
    assert.equal(formatDurationSecs(90), "1m 30s");
    assert.equal(formatDurationSecs(300), "5m");
    assert.equal(formatDurationSecs(900), "15m");
    assert.equal(formatDurationSecs(960), "16m");
    assert.equal(formatDurationSecs(43200), "12h");
    assert.equal(formatDurationSecs(86400), "1d");
    assert.equal(formatDurationSecs(90000), "1d 1h");
    assert.equal(formatDurationSecs(604800), "7d");
    assert.equal(formatDurationSecs(2592000), "30d");
    assert.equal(formatDurationSecs(-5), "");
    assert.equal(formatDurationSecs(Number.NaN), "");
  });

  it("round-trips large day counts with thousands grouping", () => {
    const secs = 1000 * 86400;
    const formatted = formatDurationSecs(secs);
    assert.equal(formatted, "1,000d");
    const parsed = parseDurationSecs(formatted);
    assert.deepEqual(parsed, { ok: true, value: secs });
  });

  it("formats milliseconds into CLDR narrow units", () => {
    assert.equal(formatDurationMs(0), "0ms");
    assert.equal(formatDurationMs(500), "500ms");
    assert.equal(formatDurationMs(1500), "1s 500ms");
    assert.equal(formatDurationMs(5000), "5s");
    assert.equal(formatDurationMs(60000), "1m");
    assert.equal(formatDurationMs(-1), "");
  });

  it("matches CLDR narrow output in fallback mode without Intl.DurationFormat", () => {
    for (const secs of [0, 2, 60, 90, 300, 900, 43200, 86400, 90000, 604800, 2592000]) {
      assert.equal(
        formatDurationSecs(secs, { useIntl: false }),
        formatDurationSecs(secs, { useIntl: true }),
      );
    }
    for (const ms of [0, 500, 1500, 5000, 60000]) {
      assert.equal(
        formatDurationMs(ms, { useIntl: false }),
        formatDurationMs(ms, { useIntl: true }),
      );
    }
    assert.equal(formatDurationSecs(1000 * 86400, { useIntl: false }), "1,000d");
  });
});

describe("CLDR narrow duration parser (seconds)", () => {
  it("parses single and compound CLDR narrow durations", () => {
    assert.deepEqual(parseDurationSecs("15m"), { ok: true, value: 900 });
    assert.deepEqual(parseDurationSecs("1m 30s"), { ok: true, value: 90 });
    assert.deepEqual(parseDurationSecs("1m30s"), { ok: true, value: 90 });
    assert.deepEqual(parseDurationSecs("1d 12h 30m 5s"), { ok: true, value: 131405 });
    assert.deepEqual(parseDurationSecs("1d, 12h"), { ok: true, value: 129600 });
    assert.deepEqual(parseDurationSecs("1d,12h"), { ok: true, value: 129600 });
    assert.deepEqual(parseDurationSecs("1w"), { ok: true, value: 604800 });
    assert.deepEqual(parseDurationSecs("1y"), { ok: true, value: 31536000 });
    assert.deepEqual(parseDurationSecs("1.5h"), { ok: true, value: 5400 });
    assert.deepEqual(parseDurationSecs("0s"), { ok: true, value: 0 });
    assert.deepEqual(parseDurationSecs("1,000d"), { ok: true, value: 86400000 });
    assert.deepEqual(parseDurationSecs("12H 30M"), { ok: true, value: 45000 });
  });

  it("supports bare numeric seconds for backward compatibility", () => {
    assert.deepEqual(parseDurationSecs("900"), { ok: true, value: 900 });
    assert.deepEqual(parseDurationSecs("0"), { ok: true, value: 0 });
    assert.deepEqual(parseDurationSecs("1,800"), { ok: true, value: 1800 });
  });

  it("validates empty, syntax, duplicates, fractional seconds, and bounds", () => {
    assert.equal(parseDurationSecs("").ok, false);
    assert.deepEqual(parseDurationSecs("", { allowEmpty: true }), { ok: true, value: null });
    assert.deepEqual(parseDurationSecs("", { defaultValue: 300 }), { ok: true, value: 300 });
    assert.equal(parseDurationSecs("-5m").ok, false);
    assert.equal(parseDurationSecs("5q").ok, false);
    assert.equal(parseDurationSecs("1m 5m").ok, false);
    assert.equal(parseDurationSecs("500ms").ok, false);
    assert.equal(parseDurationSecs("1.5s").ok, false);
    assert.equal(parseDurationSecs("1d, ").ok, false);
    assert.equal(parseDurationSecs("1d,").ok, false);
    assert.equal(parseDurationSecs("1d,, 12h").ok, false);
    assert.equal(parseDurationSecs("1d, , 12h").ok, false);
    assert.equal(parseDurationSecs("30s", { min: 60 }).ok, false);
    assert.equal(parseDurationSecs("8d", { max: 604800 }).ok, false);
    assert.deepEqual(parseDurationSecs("7d", { max: 604800 }), { ok: true, value: 604800 });
  });
});

describe("CLDR narrow duration parser (milliseconds)", () => {
  it("parses milliseconds and second/minute combinations", () => {
    assert.deepEqual(parseDurationMs("500ms"), { ok: true, value: 500 });
    assert.deepEqual(parseDurationMs("1s 500ms"), { ok: true, value: 1500 });
    assert.deepEqual(parseDurationMs("2.5s"), { ok: true, value: 2500 });
    assert.deepEqual(parseDurationMs("5s"), { ok: true, value: 5000 });
    assert.deepEqual(parseDurationMs("5000"), { ok: true, value: 5000 });
    assert.deepEqual(parseDurationMs("0ms"), { ok: true, value: 0 });
  });

  it("rejects fractional milliseconds and invalid bounds", () => {
    assert.equal(parseDurationMs("1.5ms").ok, false);
    assert.equal(parseDurationMs("0ms", { min: 1 }).ok, false);
    assert.equal(parseDurationMs("10s", { max: 5000 }).ok, false);
  });
});

