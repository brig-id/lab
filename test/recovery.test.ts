/**
 * The recovery code of brig-id/spec#22: made in the browser, split into a
 * proof that is sent and a wrapping key that is not.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { equalBytes, randomBytes } from "../src/prf/bytes.ts";
import {
  decryptField,
  encryptField,
  keyWrappingKey,
  newDataKey,
  unwrapDataKey,
  wrapDataKey,
} from "../src/prf/keys.ts";
import {
  formatRecoveryCode,
  newRecoveryCode,
  parseRecoveryCode,
  RECOVERY_AAD,
  recoveryProof,
  recoveryWrappingKey,
} from "../src/prf/recovery.ts";

test("a code is 40 base32 characters in groups of four, and reads back", async () => {
  const code = newRecoveryCode();
  const shown = await formatRecoveryCode(code);
  assert.match(shown, /^([A-Z2-7]{4}-){9}[A-Z2-7]{4}$/);
  const typed = shown.toLowerCase().replaceAll("-", " ");
  const back = await parseRecoveryCode(typed);
  assert.ok(equalBytes(back.recoveryId, code.recoveryId));
  assert.ok(equalBytes(back.secret, code.secret));
});

test("a typo, a wrong length, a letter outside base32 are refused", async () => {
  const shown = await formatRecoveryCode(newRecoveryCode());
  const at = 5;
  const other = shown[at] === "A" ? "B" : "A";
  const typo = shown.slice(0, at) + other + shown.slice(at + 1);
  await assert.rejects(parseRecoveryCode(typo), /typo/);
  await assert.rejects(parseRecoveryCode(shown.slice(0, -1)), /40 characters/);
  await assert.rejects(
    parseRecoveryCode(`${shown.slice(0, -1)}9`),
    /40 characters/,
  );
});

test("look-alike digits are read as letters, as the server does", async () => {
  // Among 64 codes, take one holding an O, an I or a B, and type it with
  // 0, 1, 8 (a code without any of them is about 1 in 2,000).
  const shown = (
    await Promise.all(
      Array.from({ length: 64 }, () => formatRecoveryCode(newRecoveryCode())),
    )
  ).find((code) => /[OIB]/.test(code));
  assert.ok(shown);
  const typed = shown
    .replaceAll("O", "0")
    .replaceAll("I", "1")
    .replaceAll("B", "8");
  assert.equal(await formatRecoveryCode(await parseRecoveryCode(typed)), shown);
});

test("the proof is stable, 32 bytes, and not the secret", async () => {
  const code = newRecoveryCode();
  const a = await recoveryProof(code);
  const b = await recoveryProof(
    await parseRecoveryCode(await formatRecoveryCode(code)),
  );
  assert.equal(a.length, 32);
  assert.ok(equalBytes(a, b));
  assert.ok(!equalBytes(a.subarray(0, 16), code.secret));
  assert.ok(!equalBytes(a, await recoveryProof(newRecoveryCode())));
});

test("the proof does not unwrap: only the code does", async () => {
  const code = newRecoveryCode();
  const dataKey = await newDataKey();
  const wrapped = await wrapDataKey(
    dataKey,
    await recoveryWrappingKey(code),
    RECOVERY_AAD,
  );
  const sealed = await encryptField(dataKey, "identity.label", "Ada Lovelace");

  // A server holds the proof. Used as if it were a secret, or as a PRF
  // output, it opens nothing.
  const proof = await recoveryProof(code);
  await assert.rejects(
    unwrapDataKey(
      wrapped,
      await recoveryWrappingKey({
        recoveryId: code.recoveryId,
        secret: proof.subarray(0, 16),
      }),
      RECOVERY_AAD,
    ),
    { name: "OperationError" },
  );
  await assert.rejects(
    unwrapDataKey(wrapped, await keyWrappingKey(proof), RECOVERY_AAD),
    {
      name: "OperationError",
    },
  );

  const typed = await parseRecoveryCode(await formatRecoveryCode(code));
  const back = await unwrapDataKey(
    wrapped,
    await recoveryWrappingKey(typed),
    RECOVERY_AAD,
  );
  assert.equal(
    await decryptField(back, "identity.label", sealed),
    "Ada Lovelace",
  );
});

test("one data key, wrapped for two passkeys and the code: each gives it back", async () => {
  const dataKey = await newDataKey();
  const sealed = await encryptField(dataKey, "identity.label", "Grace Hopper");
  const first = { prf: randomBytes(32), id: randomBytes(16) };
  const second = { prf: randomBytes(32), id: randomBytes(16) };
  const code = newRecoveryCode();

  const w1 = await wrapDataKey(
    dataKey,
    await keyWrappingKey(first.prf),
    first.id,
  );
  // A later session: the first passkey unwraps it, extractable, to wrap it
  // for the second passkey and for the code.
  const session = await unwrapDataKey(
    w1,
    await keyWrappingKey(first.prf),
    first.id,
    true,
  );
  const w2 = await wrapDataKey(
    session,
    await keyWrappingKey(second.prf),
    second.id,
  );
  const wr = await wrapDataKey(
    session,
    await recoveryWrappingKey(code),
    RECOVERY_AAD,
  );

  const copies = [
    [w1, await keyWrappingKey(first.prf), first.id],
    [w2, await keyWrappingKey(second.prf), second.id],
    [wr, await recoveryWrappingKey(code), RECOVERY_AAD],
  ] as const;
  const read = await Promise.all(
    copies.map(async ([wrapped, kek, aad]) =>
      decryptField(
        await unwrapDataKey(wrapped, kek, aad),
        "identity.label",
        sealed,
      ),
    ),
  );
  assert.deepEqual(read, ["Grace Hopper", "Grace Hopper", "Grace Hopper"]);
  // A copy is bound to its passkey: the second's copy under the first's id fails.
  await assert.rejects(
    unwrapDataKey(w2, await keyWrappingKey(second.prf), first.id),
    {
      name: "OperationError",
    },
  );
});
