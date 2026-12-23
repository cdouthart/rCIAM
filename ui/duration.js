/**
 * Unicode CLDR narrow duration formatting and parsing helpers.
 *
 * Output uses `Intl.DurationFormat("en", { style: "narrow" })` when available,
 * decomposed into fixed-length units (d, h, m, s, and ms for millisecond fields)
 * to avoid CLDR's ambiguous "1m" (month vs. minute) and keep wire conversions exact.
 *
 * Parsing accepts CLDR narrow single or compound expressions (e.g. "30d", "12h",
 * "15m", "1m 30s", "1d, 12h", "1.5h", "500ms", "1,000d") as well as bare numeric
 * values interpreted in the field's default unit.
 */
(function (root) {
  "use strict";

  const HAS_INTL_DURATION_FORMAT =
    typeof Intl !== "undefined" && typeof Intl.DurationFormat === "function";

  const NARROW_FMT = HAS_INTL_DURATION_FORMAT
    ? new Intl.DurationFormat("en", { style: "narrow" })
    : null;
  const NARROW_ZERO_SEC_FMT = HAS_INTL_DURATION_FORMAT
    ? new Intl.DurationFormat("en", { style: "narrow", secondsDisplay: "always" })
    : null;
  const NARROW_ZERO_MS_FMT = HAS_INTL_DURATION_FORMAT
    ? new Intl.DurationFormat("en", { style: "narrow", millisecondsDisplay: "always" })
    : null;

  const UNIT_TO_MS = {
    y: 365 * 86_400_000,
    w: 7 * 86_400_000,
    d: 86_400_000,
    h: 3_600_000,
    m: 60_000,
    s: 1_000,
    ms: 1,
  };

  const BARE_NUMBER_RE = /^(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$/;
  const TOKEN_RE = /((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*(ms|y|w|d|h|m|s)/gi;
  const SEP_RE = /^[\s,]*/;

  function formatNumberFallback(n) {
    return n >= 1000 ? n.toLocaleString("en-US") : String(n);
  }

  function formatParts(parts, useIntl) {
    if (useIntl && NARROW_FMT) {
      return NARROW_FMT.format(parts);
    }
    const order = [
      ["days", "d"],
      ["hours", "h"],
      ["minutes", "m"],
      ["seconds", "s"],
      ["milliseconds", "ms"],
    ];
    const out = [];
    for (const [key, suffix] of order) {
      if (parts[key]) {
        out.push(`${formatNumberFallback(parts[key])}${suffix}`);
      }
    }
    return out.join(" ");
  }

  function formatDurationSecs(seconds, options = {}) {
    const useIntl = options.useIntl !== false;
    if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) {
      return "";
    }
    const total = Math.round(seconds);
    if (total === 0) {
      return useIntl && NARROW_ZERO_SEC_FMT
        ? NARROW_ZERO_SEC_FMT.format({ seconds: 0 })
        : "0s";
    }
    const days = Math.floor(total / 86_400);
    const hours = Math.floor((total % 86_400) / 3_600);
    const minutes = Math.floor((total % 3_600) / 60);
    const secs = total % 60;
    const parts = {};
    if (days) parts.days = days;
    if (hours) parts.hours = hours;
    if (minutes) parts.minutes = minutes;
    if (secs) parts.seconds = secs;
    return formatParts(parts, useIntl);
  }

  function formatDurationMs(ms, options = {}) {
    const useIntl = options.useIntl !== false;
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) {
      return "";
    }
    const total = Math.round(ms);
    if (total === 0) {
      return useIntl && NARROW_ZERO_MS_FMT
        ? NARROW_ZERO_MS_FMT.format({ milliseconds: 0 })
        : "0ms";
    }
    const days = Math.floor(total / 86_400_000);
    const hours = Math.floor((total % 86_400_000) / 3_600_000);
    const minutes = Math.floor((total % 3_600_000) / 60_000);
    const seconds = Math.floor((total % 60_000) / 1_000);
    const milliseconds = total % 1_000;
    const parts = {};
    if (days) parts.days = days;
    if (hours) parts.hours = hours;
    if (minutes) parts.minutes = minutes;
    if (seconds) parts.seconds = seconds;
    if (milliseconds) parts.milliseconds = milliseconds;
    return formatParts(parts, useIntl);
  }

  function parseCldrDurationToMs(raw, defaultUnit = "s") {
    if (raw === null || raw === undefined) {
      return { ok: false, error: "Invalid duration." };
    }
    const str = String(raw).trim();
    if (!str) {
      return { ok: false, error: "Duration is empty." };
    }
    if (str.startsWith("-")) {
      return { ok: false, error: "Duration cannot be negative." };
    }
    if (BARE_NUMBER_RE.test(str)) {
      const value = Number(str.replace(/,/g, ""));
      const multiplier = defaultUnit === "ms" ? 1 : 1_000;
      const totalMs = value * multiplier;
      if (!Number.isFinite(totalMs) || totalMs < 0 || totalMs > Number.MAX_SAFE_INTEGER) {
        return { ok: false, error: "Duration is out of range." };
      }
      return { ok: true, ms: totalMs };
    }

    let cursor = 0;
    let totalMs = 0;
    let matchCount = 0;
    const seenUnits = new Set();

    while (cursor < str.length) {
      if (matchCount > 0) {
        const rest = str.slice(cursor);
        const sepMatch = SEP_RE.exec(rest);
        const sep = sepMatch ? sepMatch[0] : "";
        if (sep.includes(",") && !/,\s/.test(sep)) {
          return { ok: false, error: `Invalid separator in duration "${str}".` };
        }
        // Reject multiple commas or trailing separators.
        if ((sep.match(/,/g) || []).length > 1) {
          return { ok: false, error: `Invalid separator in duration "${str}".` };
        }
        cursor += sep.length;
        if (cursor >= str.length) {
          return { ok: false, error: `Trailing separator in duration "${str}".` };
        }
      }

      TOKEN_RE.lastIndex = cursor;
      const match = TOKEN_RE.exec(str);
      if (!match || match.index !== cursor) {
        return { ok: false, error: `Could not parse "${str.slice(cursor)}".` };
      }

      const numStr = match[1].replace(/,/g, "");
      const unit = match[2].toLowerCase();
      if (seenUnits.has(unit)) {
        return { ok: false, error: `Duplicate unit "${unit}" in duration.` };
      }
      seenUnits.add(unit);

      const amount = Number(numStr);
      if (!Number.isFinite(amount) || amount < 0) {
        return { ok: false, error: `Invalid number "${match[1]}".` };
      }

      totalMs += amount * UNIT_TO_MS[unit];
      if (!Number.isFinite(totalMs) || totalMs > Number.MAX_SAFE_INTEGER) {
        return { ok: false, error: "Duration is out of range." };
      }

      cursor += match[0].length;
      matchCount += 1;
    }

    if (matchCount === 0) {
      return { ok: false, error: `Could not parse "${str}".` };
    }

    return { ok: true, ms: totalMs };
  }

  function parseDurationSecs(raw, options = {}) {
    const {
      min = 0,
      max = Infinity,
      allowEmpty = false,
      defaultValue = null,
      label = "Duration",
    } = options;

    const str = raw === null || raw === undefined ? "" : String(raw).trim();
    if (!str) {
      if (defaultValue !== null && defaultValue !== undefined) {
        return { ok: true, value: defaultValue };
      }
      if (allowEmpty) {
        return { ok: true, value: null };
      }
      return { ok: false, error: `${label} is required (e.g. 15m, 1h 30m, 1d).` };
    }

    const parsed = parseCldrDurationToMs(str, "s");
    if (!parsed.ok) {
      return {
        ok: false,
        error: `${label}: ${parsed.error} Use CLDR narrow format (e.g. 15m, 1h 30m, 7d) or seconds.`,
      };
    }

    const secs = Math.round(parsed.ms / 1_000);
    if (Math.abs(parsed.ms - secs * 1_000) >= 1e-6) {
      return {
        ok: false,
        error: `${label} must be a whole number of seconds (e.g. 90s, 1m 30s, 15m).`,
      };
    }

    if (secs < min) {
      return { ok: false, error: `${label} must be at least ${formatDurationSecs(min)}.` };
    }
    if (secs > max) {
      return { ok: false, error: `${label} must be at most ${formatDurationSecs(max)}.` };
    }
    return { ok: true, value: secs };
  }

  function parseDurationMs(raw, options = {}) {
    const {
      min = 0,
      max = Infinity,
      allowEmpty = false,
      defaultValue = null,
      label = "Duration",
    } = options;

    const str = raw === null || raw === undefined ? "" : String(raw).trim();
    if (!str) {
      if (defaultValue !== null && defaultValue !== undefined) {
        return { ok: true, value: defaultValue };
      }
      if (allowEmpty) {
        return { ok: true, value: null };
      }
      return { ok: false, error: `${label} is required (e.g. 5s, 500ms, 1s 500ms).` };
    }

    const parsed = parseCldrDurationToMs(str, "ms");
    if (!parsed.ok) {
      return {
        ok: false,
        error: `${label}: ${parsed.error} Use CLDR narrow format (e.g. 5s, 500ms, 1s 500ms) or milliseconds.`,
      };
    }

    const ms = Math.round(parsed.ms);
    if (Math.abs(parsed.ms - ms) >= 1e-6) {
      return {
        ok: false,
        error: `${label} must be a whole number of milliseconds (e.g. 500ms, 1s 500ms, 5s).`,
      };
    }

    if (ms < min) {
      return { ok: false, error: `${label} must be at least ${formatDurationMs(min)}.` };
    }
    if (ms > max) {
      return { ok: false, error: `${label} must be at most ${formatDurationMs(max)}.` };
    }
    return { ok: true, value: ms };
  }

  const api = {
    formatDurationSecs,
    formatDurationMs,
    parseCldrDurationToMs,
    parseDurationSecs,
    parseDurationMs,
  };

  Object.assign(root, api);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);

