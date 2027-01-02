/**
 * Strict ISO-8601 timestamp parsing, validation, and UTC normalization helpers.
 * Eliminates unsafe SQLite string comparisons across mixed offsets/fractional seconds
 * and rejects impossible calendar dates (e.g. 2027-02-30) that Date.parse silently rolls over.
 */

const ISO_WITH_OFFSET_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

const CANONICAL_UTC_MS_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/;

function isValidCalendarDateTime(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
): boolean {
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > 31) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;

  const check = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (!Number.isFinite(check.getTime())) return false;

  return (
    check.getUTCFullYear() === year &&
    check.getUTCMonth() === month - 1 &&
    check.getUTCDate() === day &&
    check.getUTCHours() === hour &&
    check.getUTCMinutes() === minute &&
    check.getUTCSeconds() === second
  );
}

/**
 * Parses an ISO-8601 timestamp with explicit UTC 'Z' or '±HH:MM' offset into epoch ms.
 * Returns null for empty, non-string, malformed, timezone-less, out-of-range offset,
 * or impossible calendar timestamps.
 */
export function parseStrictIsoTimestampMs(raw: unknown): number | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const match = ISO_WITH_OFFSET_RE.exec(trimmed);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7] ?? '';
  const tz = match[8];

  if (!isValidCalendarDateTime(year, month, day, hour, minute, second)) {
    return null;
  }

  let offsetMs = 0;
  if (tz !== 'Z') {
    const sign = match[9] === '+' ? 1 : -1;
    const tzHours = Number(match[10]);
    const tzMinutes = Number(match[11]);
    if (tzHours > 23 || tzMinutes > 59) return null;
    offsetMs = sign * (tzHours * 60 + tzMinutes) * 60 * 1000;
  }

  // Truncate/pad fractional seconds to millisecond precision.
  const msStr = (fracRaw + '000').slice(0, 3);
  const ms = Number(msStr);

  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, ms) - offsetMs;
  if (!Number.isFinite(utcMs)) return null;
  return utcMs;
}

/**
 * Normalizes a valid strict ISO-8601 timestamp (any valid offset) into canonical UTC `.SSSZ`.
 * Returns null if the input is invalid.
 */
export function normalizeIsoToUtc(raw: unknown): string | null {
  const ms = parseStrictIsoTimestampMs(raw);
  if (ms === null) return null;
  return new Date(ms).toISOString();
}

/**
 * Validates exact canonical UTC millisecond format: YYYY-MM-DDTHH:mm:ss.SSSZ.
 * Rejects missing milliseconds, variable-length fractions, non-Z offsets, and calendar rollovers.
 */
export function isCanonicalUtcMsTimestamp(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  const match = CANONICAL_UTC_MS_RE.exec(raw);
  if (!match) return false;
  return isValidCalendarDateTime(
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    Number(match[4]),
    Number(match[5]),
    Number(match[6]),
  );
}
