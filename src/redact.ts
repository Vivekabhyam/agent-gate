const REDACTED = "[REDACTED]";

const INLINE_SECRET_PATTERNS: ReadonlyArray<RegExp> = [
  // Bearer / Basic auth headers
  /\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi,
  /\b(Basic\s+)[A-Za-z0-9+/]+=*/gi,
  // Common provider API key prefixes
  /\b(sk-[A-Za-z0-9_-]{16,})\b/g,
  /\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(xox[baprs]-[A-Za-z0-9-]{16,})\b/g,
];

/**
 * Scrubs common secret/token formats embedded inside arbitrary strings.
 */
export function redactString(value: string): string {
  let out = value;
  for (const pattern of INLINE_SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (match, prefix?: string) => {
      if (prefix && (prefix.startsWith("Bearer ") || prefix.startsWith("Basic "))) {
        return `${prefix}${REDACTED}`;
      }
      return REDACTED;
    });
  }
  return out;
}

/**
 * Deeply clones a value while replacing values for sensitive keys and scrubbing inline tokens.
 * Handles circular references safely without throwing.
 */
export function redactValue(
  value: unknown,
  sensitiveKeys: ReadonlyArray<string>,
  seen: WeakSet<object> = new WeakSet()
): unknown {
  if (typeof value === "string") {
    return redactString(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, sensitiveKeys, seen));
  }

  const normalizedKeys = sensitiveKeys.map((k) => k.toLowerCase());
  const out: Record<string, unknown> = {};

  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const lowerKey = key.toLowerCase();
    const isSensitive = normalizedKeys.some(
      (sk) => lowerKey === sk || lowerKey.includes(sk)
    );
    out[key] = isSensitive ? REDACTED : redactValue(entry, sensitiveKeys, seen);
  }

  return out;
}
