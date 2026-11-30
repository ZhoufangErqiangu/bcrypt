import { timingSafeEqual } from "node:crypto";
import { base642Base64BCrypt, base64BCrypt2Base64 } from "./base64";
import { C_ORIG } from "./constant";
import { crypt } from "./crypt";
import { generateSalt } from "./slat";

export const SALT_LENGTH = 16;

export const GENSALT_DEFAULT_LOG2_ROUNDS = 10;

export const BLOWFISH_NUM_ROUNDS = 16;

/** Algorithm marker written by this library. */
export const ALG = "2a";

export type SupportedAlgs = "2a" | "2b" | "2y";

/** Algorithms accepted by {@link verify}. They only differ for passwords over 72 bytes, which this library rejects. */
export const SUPPORTED_ALGS: Array<SupportedAlgs> = ["2a", "2b", "2y"] as const;

export const MIN_COST = 4;

export const MAX_COST = 31;

/** bcrypt only consumes the first 72 bytes of the password. */
export const MAX_PASSWORD_BYTES = 72;

/**
 * `verify` refuses hashes whose cost is above this value by default.
 * A cost of 31 would block the event loop for hours; 14 takes roughly 1s
 * with this pure TypeScript implementation.
 */
export const DEFAULT_MAX_VERIFY_COST = 14;

/** Cost recommended when rehashing an existing hash. */
export const DEFAULT_REHASH_COST = 12;

const BCRYPT_SALT_RE = /^[./A-Za-z0-9]{22}$/;

// $2a$/$2b$/$2y$ + 2 digit cost + 22 char salt + 31 char digest = 60 chars
const BCRYPT_HASH_RE = /^\$2([aby])\$([0-9]{2})\$([./A-Za-z0-9]{53})$/;

interface ParsedHash {
  alg: SupportedAlgs;
  cost: number;
  salt: string;
  digest: string;
}

/**
 * Parse a stored bcrypt hash without throwing.
 * @returns parsed parts, or null when the hash is not a supported bcrypt hash
 */
function parseHash(existHash: unknown): ParsedHash | null {
  if (typeof existHash !== "string") {
    return null;
  }

  const match = BCRYPT_HASH_RE.exec(existHash);
  if (match === null) {
    return null;
  }

  const cost = Number(match[2]);
  if (!Number.isInteger(cost) || cost < MIN_COST || cost > MAX_COST) {
    return null;
  }

  return {
    alg: match[1] as ParsedHash["alg"],
    cost,
    salt: match[3].slice(0, 22),
    digest: match[3].slice(22),
  };
}

/**
 * True when the string contains an unpaired UTF-16 surrogate. `Buffer.from`
 * replaces those with U+FFFD, which would make different inputs collide.
 */
function hasLoneSurrogate(value: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(
    value,
  );
}

/**
 * Validate a password before hashing. Unsupported values are rejected
 * explicitly instead of being silently truncated or mangled.
 */
function assertPassword(content: unknown): asserts content is string {
  if (typeof content !== "string") {
    throw new TypeError("content must be a string");
  }
  if (content.includes("\x00")) {
    throw new TypeError("content must not contain NUL (\\x00)");
  }
  if (hasLoneSurrogate(content)) {
    throw new TypeError("content must be well-formed Unicode");
  }

  const byteLength = Buffer.byteLength(content, "utf8");
  if (byteLength > MAX_PASSWORD_BYTES) {
    throw new RangeError(
      `content must be at most ${MAX_PASSWORD_BYTES} bytes when UTF-8 encoded ` +
        `(got ${byteLength})`,
    );
  }
}

/**
 * Non-throwing counterpart of {@link assertPassword}, used by verify so that
 * malformed credentials can never turn a 401 into a 500.
 */
function isAcceptablePassword(content: unknown): content is string {
  if (typeof content !== "string") {
    return false;
  }
  if (content.includes("\x00")) {
    return false;
  }
  if (hasLoneSurrogate(content)) {
    return false;
  }
  return Buffer.byteLength(content, "utf8") <= MAX_PASSWORD_BYTES;
}

function assertCost(cost: unknown): asserts cost is number {
  if (
    typeof cost !== "number" ||
    !Number.isInteger(cost) ||
    cost < MIN_COST ||
    cost > MAX_COST
  ) {
    throw new RangeError(
      `cost must be an integer between ${MIN_COST} and ${MAX_COST}`,
    );
  }
}

function assertSalt(salt: unknown): asserts salt is string {
  if (typeof salt !== "string" || !BCRYPT_SALT_RE.test(salt)) {
    throw new TypeError(
      "salt must be a 22-character string in the bcrypt base64 alphabet",
    );
  }
  if (Buffer.from(base64BCrypt2Base64(salt), "base64").length !== SALT_LENGTH) {
    throw new TypeError(`salt must decode to exactly ${SALT_LENGTH} bytes`);
  }
}

function encodeSalt(salt: Buffer): string {
  return base642Base64BCrypt(salt.toString("base64"));
}

function decodeSalt(salt: string): Buffer {
  const decoded = Buffer.from(base64BCrypt2Base64(salt), "base64");
  if (decoded.length !== SALT_LENGTH) {
    throw new Error("Invalid salt");
  }
  return decoded;
}

/**
 * Run the bcrypt primitive and format the result.
 * @param content validated password
 * @param cost validated cost
 * @param salt validated 22-character bcrypt base64 salt
 */
function computeBcrypt(
  content: string,
  cost: number,
  salt: string,
): { hash: string; digest: string } {
  const cc = cost.toString(10).padStart(2, "0");
  // Append the terminator unconditionally, as jBCrypt does. NUL bytes are
  // rejected in assertPassword/isAcceptablePassword, so this can never create
  // the "abc" / "abc\0" collision.
  const passwordBytes = Buffer.from(`${content}\x00`, "utf8");
  const h = crypt(
    Uint8Array.from(passwordBytes),
    Uint8Array.from(decodeSalt(salt)),
    cost,
  );
  const digest = base642Base64BCrypt(
    Buffer.from(h).toString("base64", 0, C_ORIG.length * 4 - 1),
  );
  if (digest.length !== 31) {
    throw new Error("Invalid hash");
  }
  return { hash: `$${ALG}$${cc}$${salt}${digest}`, digest };
}

/**
 * Hash a password using the bcrypt algorithm.
 * @param content password, UTF-8, at most 72 bytes, no NUL / lone surrogates
 * @param cost cost, integer between 4 and 31, default is 10, bigger is slower
 * @param salt salt, 22 characters in the bcrypt base64 alphabet (16 bytes)
 * @returns hash
 */
export function hash(
  content: string,
  cost: number = GENSALT_DEFAULT_LOG2_ROUNDS,
  salt?: string,
): string {
  assertPassword(content);
  assertCost(cost);

  if (salt === undefined) {
    return computeBcrypt(content, cost, encodeSalt(generateSalt())).hash;
  }

  assertSalt(salt);
  return computeBcrypt(content, cost, salt).hash;
}

export interface VerifyOptions {
  /**
   * Reject hashes with a cost above this value before running bcrypt.
   * Defaults to {@link DEFAULT_MAX_VERIFY_COST}.
   */
  maxCost?: number;
}

/**
 * Verify a password against a stored bcrypt hash. Accepts `$2a$`, `$2b$` and
 * `$2y$` hashes. This function never throws for malformed input; it returns
 * `false` instead.
 * @param content password
 * @param existHash stored hash
 * @param options verification options
 * @returns true if the password is correct
 */
export function verify(
  content: string,
  existHash: string,
  options: VerifyOptions = {},
): boolean {
  if (typeof content !== "string" || typeof existHash !== "string") {
    return false;
  }

  const parsed = parseHash(existHash);
  if (parsed === null) {
    return false;
  }

  const maxCost = options.maxCost ?? DEFAULT_MAX_VERIFY_COST;
  if (!Number.isInteger(maxCost) || maxCost < MIN_COST || maxCost > MAX_COST) {
    throw new RangeError(
      `maxCost must be an integer between ${MIN_COST} and ${MAX_COST}`,
    );
  }
  if (parsed.cost > maxCost) {
    return false;
  }

  if (!isAcceptablePassword(content)) {
    return false;
  }

  try {
    const { digest } = computeBcrypt(content, parsed.cost, parsed.salt);
    const actual = Buffer.from(digest, "utf8");
    const expected = Buffer.from(parsed.digest, "utf8");
    return (
      actual.length === expected.length && timingSafeEqual(actual, expected)
    );
  } catch {
    // Dirty data must not escape as an exception.
    return false;
  }
}

/**
 * Tell whether a stored hash should be replaced after a successful login.
 * Invalid or unsupported hashes return `true` so they get migrated.
 * `$2a$`, `$2b$` and `$2y$` are treated as equivalent; only the cost matters.
 * @param existHash stored hash
 * @param targetCost desired cost, default is 12
 * @returns true if the hash should be regenerated
 */
export function needsRehash(
  existHash: string,
  targetCost: number = DEFAULT_REHASH_COST,
): boolean {
  assertCost(targetCost);

  const parsed = parseHash(existHash);
  if (parsed === null) {
    return true;
  }

  return parsed.cost < targetCost;
}

export * from "./base64";
export * from "./crypt";
export * from "./slat";
