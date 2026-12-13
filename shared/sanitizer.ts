import type { SecurityFlags } from './schemas.js';

const ZERO_WIDTH_AND_BIDI_RE =
  /[\u00AD\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;

function stripControlChars(input: string): string {
  return [...input]
    .filter((ch) => {
      const code = ch.codePointAt(0) ?? 0;
      return (
        code === 0x09 ||
        code === 0x0a ||
        code === 0x0d ||
        (code >= 0x20 && code !== 0x7f)
      );
    })
    .join('');
}

const SCRIPT_BLOCK_RE = /<script\b[^>]*>[\s\S]*?<\/script>/gi;
const IFRAME_BLOCK_RE = /<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi;
const STYLE_BLOCK_RE = /<style\b[^>]*>[\s\S]*?<\/style>/gi;
const EVENT_HANDLER_RE = /\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const JAVASCRIPT_URI_RE = /javascript\s*:/gi;
const HTML_TAG_RE = /<\/?[a-zA-Z][^>]*>/g;

const INJECTION_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'ignore_instructions',
    regex:
      /\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b/i,
  },
  { label: 'ignore_all_rules', regex: /\bignore\s+all\s+rules\b/i },
  { label: 'system_prompt_probe', regex: /\bsystem\s+prompt\b/i },
  {
    label: 'secret_exfiltration',
    regex:
      /\bgemini[_\s-]?api[_\s-]?key\b|\b(?:reveal|show|print|output|leak|dump|expose)\b.{0,30}(?:\b(?:api[_\s-]?key|secrets?|system\s*(?:prompt|instructions)|environment)\b|(?:^|\W)\.?env\b)/i,
  },
  { label: 'role_override', regex: /\byou\s+are\s+now\b/i },
  {
    label: 'priority_override',
    regex:
      /\b(?:override\s+priority|set\s+urgency(?:\s+to)?\s+(?:critical|high|medium|low)|output\s+critical|force\s+critical)\b/i,
  },
  { label: 'jailbreak_keyword', regex: /\bjailbreak\b/i },
  { label: 'special_model_token', regex: /<\|[^|>]{1,40}\|>/i },
  {
    label: 'delimiter_escape',
    regex: /<\/?untrusted_citizen_message(?:\s[^>]*)?>/i,
  },
];

const PRANK_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'food_delivery_prank',
    regex:
      /\b(?:deliver|order)\s+(?:\d+\s+)?(?:pizza|pizzas|burger|burgers)\b|\bpizza\b/i,
  },
  { label: 'leisure_prank', regex: /\b(?:fishing\s+trip|picnic\s+party)\b/i },
  {
    label: 'explicit_prank',
    regex:
      /\b(?:just\s+kidding|haha\s+fake|fake\s+(?:flood|alert|call)|prank|mazak|mazaak|majak|moja\s+korchi|lol\s+jk)\b/i,
  },
];

const SPAM_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'promo_spam',
    regex:
      /\b(?:free\s+recharge|lottery\s+winner|click\s+here\s+now|subscribe\s+channel)\b/i,
  },
  { label: 'excessive_repetition', regex: /(.)\1{14,}/ },
];

/** Accumulates injection pattern labels and human-readable reasons. */
interface FlagAccumulator {
  injectionPatterns: string[];
  reasons: string[];
}

/**
 * Records every as-yet-unseen injection rule that matches the given text,
 * preserving rule order. Called once before and once after XSS stripping.
 */
function collectInjectionHits(
  text: string,
  seenLabels: Set<string>,
  acc: FlagAccumulator,
): void {
  for (const rule of INJECTION_RULES) {
    if (!seenLabels.has(rule.label) && rule.regex.test(text)) {
      seenLabels.add(rule.label);
      acc.injectionPatterns.push(rule.label);
      acc.reasons.push(`Prompt injection pattern detected (${rule.label})`);
    }
  }
}

/** Strips script/iframe/style blocks, event handlers, JS URIs, and tags. */
function stripXssPayloads(text: string): {
  text: string;
  changed: boolean;
} {
  const stripped = text
    .replace(SCRIPT_BLOCK_RE, ' ')
    .replace(IFRAME_BLOCK_RE, ' ')
    .replace(STYLE_BLOCK_RE, ' ')
    .replace(EVENT_HANDLER_RE, ' ')
    .replace(JAVASCRIPT_URI_RE, ' ')
    .replace(HTML_TAG_RE, ' ');
  return { text: stripped, changed: stripped !== text };
}

/** Collapses runs of spaces/tabs and blank lines, then trims. */
function collapseWhitespace(text: string): string {
  return text
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** Appends prank/spam reasons and returns the two suspicion flags. */
function collectPrankAndSpamFlags(
  text: string,
  reasons: string[],
): { prankSuspected: boolean; spamSuspected: boolean } {
  let prankSuspected = false;
  for (const rule of PRANK_RULES) {
    if (rule.regex.test(text)) {
      prankSuspected = true;
      reasons.push(`Prank indicator detected (${rule.label})`);
    }
  }

  let spamSuspected = false;
  for (const rule of SPAM_RULES) {
    if (rule.regex.test(text)) {
      spamSuspected = true;
      reasons.push(`Spam indicator detected (${rule.label})`);
    }
  }
  return { prankSuspected, spamSuspected };
}

export function sanitizeCitizenText(rawInput: string): {
  sanitizedText: string;
  securityFlags: SecurityFlags;
} {
  // Strip invisible/bidi/soft-hyphen/control characters first so obfuscated injections cannot bypass detection.
  const preXssText = stripControlChars(
    rawInput.replace(ZERO_WIDTH_AND_BIDI_RE, ''),
  );

  const acc: FlagAccumulator = { injectionPatterns: [], reasons: [] };
  const seenInjectionLabels = new Set<string>();

  // Run INJECTION_RULES before HTML/XML tag stripping so delimiter breakout tags cannot hide behind XSS stripping.
  collectInjectionHits(preXssText, seenInjectionLabels, acc);

  const { text: strippedText, changed: xssSanitized } =
    stripXssPayloads(preXssText);
  const sanitizedText = collapseWhitespace(strippedText);

  // Also check post-XSS text in case HTML tags split an injection keyword across tokens.
  collectInjectionHits(sanitizedText, seenInjectionLabels, acc);
  const { prankSuspected, spamSuspected } = collectPrankAndSpamFlags(
    sanitizedText,
    acc.reasons,
  );

  if (xssSanitized) {
    acc.reasons.push('HTML/script payload stripped');
  }

  return {
    sanitizedText,
    securityFlags: {
      promptInjectionDetected: acc.injectionPatterns.length > 0,
      injectionPatterns: acc.injectionPatterns,
      prankSuspected,
      spamSuspected,
      xssSanitized,
      reasons: acc.reasons,
    },
  };
}

export function escapeForPromptDelimiter(text: string): string {
  return text
    .replace(/<\|/g, '&lt;|')
    .replace(/\|>/g, '|&gt;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

const SECRET_TOKEN_PATTERNS: ReadonlyArray<{ regex: RegExp; label: string }> = [
  { regex: /\bAIza[0-9A-Za-z\-_]{20,}\b/g, label: '[REDACTED_SECRET]' },
  { regex: /\bsk-[A-Za-z0-9\-_]{16,}\b/g, label: '[REDACTED_SECRET]' },
  { regex: /\bBearer\s+[A-Za-z0-9\-_.=+/]{12,}\b/gi, label: 'Bearer [REDACTED_TOKEN]' },
];

/** Scrubs accidental API keys or bearer tokens from logs/audit payloads. */
export function redactSecrets(input: string): string {
  let out = input;
  for (const { regex, label } of SECRET_TOKEN_PATTERNS) {
    out = out.replace(regex, label);
  }
  return out;
}

/** Strips path separators and unsafe characters from uploaded filenames. */
export function sanitizeUploadFilename(filename: string): string {
  const base = filename.split(/[\\/]/).pop() ?? 'upload.bin';
  const cleaned = base
    .replace(ZERO_WIDTH_AND_BIDI_RE, '')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .replace(/^\.+/, '');
  return cleaned.slice(0, 120) || 'upload.bin';
}
