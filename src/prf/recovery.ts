/**
 * The recovery code of brig-id/spec#22, made in the browser.
 *
 * The layout is the server's today (`protocol.md` §7): 25 bytes, shown as
 * 40 base32 characters in groups of four.
 *
 *   recovery id (8) ‖ secret (16) ‖ check byte (1)
 *
 * What changes is who makes it, and what leaves the browser. The browser
 * draws the code and derives two values from the secret. One proves the
 * right to recover and is sent; the other wraps the data key and is never
 * sent:
 *
 *   proof        = HKDF-SHA-256(ikm = secret, salt = empty, info = PROOF_INFO), 32 bytes
 *   wrapping key = HKDF-SHA-256(ikm = secret, salt = empty, info = WRAP_INFO) → AES-256-GCM
 *
 * The server stores a verifier of the proof, as it stores one of the
 * secret today. From the proof it cannot compute the wrapping key: both
 * are independent outputs of HKDF over a 128-bit secret it never sees.
 *
 * The check byte is SHA-256 here, not SHA3-256 as on the server: WebCrypto
 * has no SHA-3. A code made in the browser is a new format (`-v2`).
 */
import { type Bytes, concat, randomBytes } from "./bytes.ts";

export const RECOVERY_ID_LEN = 8;
export const SECRET_LEN = 16;
const CODE_LEN = RECOVERY_ID_LEN + SECRET_LEN + 1;

export const CHECK_INFO = "brigid-recovery-check-v2";
export const PROOF_INFO = "brigid-recovery-proof-v1";
export const WRAP_INFO = "brigid-recovery-wrapping-key-v1";
/** What a wrapped data key for the recovery code is bound to. */
export const RECOVERY_AAD = new TextEncoder().encode("brigid-recovery");

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export interface RecoveryCode {
  recoveryId: Bytes;
  secret: Bytes;
}

export function newRecoveryCode(): RecoveryCode {
  return {
    recoveryId: randomBytes(RECOVERY_ID_LEN),
    secret: randomBytes(SECRET_LEN),
  };
}

async function checkByte(recoveryId: Bytes, secret: Bytes): Promise<number> {
  const input = concat(
    new TextEncoder().encode(CHECK_INFO),
    recoveryId,
    secret,
  );
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input))[0]!;
}

function base32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function unbase32(text: string): Bytes | undefined {
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const c of text) {
    const digit = ALPHABET.indexOf(c);
    if (digit < 0) return undefined;
    value = ((value << 5) | digit) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

/** The code as a person sees it: `ABCD-EFGH-…`, 40 characters. */
export async function formatRecoveryCode(code: RecoveryCode): Promise<string> {
  const raw = concat(code.recoveryId, code.secret, [
    await checkByte(code.recoveryId, code.secret),
  ]);
  return base32(raw).match(/.{4}/g)!.join("-");
}

/**
 * Reads a typed code. Case, dashes and spaces do not matter, and the digits
 * typed for look-alike letters (0, 1, 8) are read as O, I, B, as the server
 * does.
 */
export async function parseRecoveryCode(typed: string): Promise<RecoveryCode> {
  const normalized = typed
    .replace(/[\s-]/g, "")
    .toUpperCase()
    .replaceAll("0", "O")
    .replaceAll("1", "I")
    .replaceAll("8", "B");
  const raw = normalized.length === 40 ? unbase32(normalized) : undefined;
  if (!raw || raw.length !== CODE_LEN)
    throw new Error("a recovery code is 40 characters (A–Z and 2–7)");
  const recoveryId = raw.slice(0, RECOVERY_ID_LEN);
  const secret = raw.slice(RECOVERY_ID_LEN, CODE_LEN - 1);
  if ((await checkByte(recoveryId, secret)) !== raw[CODE_LEN - 1])
    throw new Error("this recovery code has a typo");
  return { recoveryId, secret };
}

async function hkdf(secret: Bytes): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", secret, "HKDF", false, [
    "deriveKey",
    "deriveBits",
  ]);
}

function params(info: string): HkdfParams {
  return {
    name: "HKDF",
    hash: "SHA-256",
    salt: new Uint8Array(0),
    info: new TextEncoder().encode(info),
  };
}

/** What is sent to the server to recover: it proves, and decrypts nothing. */
export async function recoveryProof(code: RecoveryCode): Promise<Bytes> {
  const bits = await crypto.subtle.deriveBits(
    params(PROOF_INFO),
    await hkdf(code.secret),
    256,
  );
  return new Uint8Array(bits);
}

/** The key that wraps the data key for the code. Never leaves the browser. */
export async function recoveryWrappingKey(
  code: RecoveryCode,
): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    params(WRAP_INFO),
    await hkdf(code.secret),
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"],
  );
}
