// Test-only signer for the suite. It makes a throwaway Ed25519 key and signs licenses with it. The
// release build trusts only the public key built into src/passkey.swift, so nothing signed here
// works on a real install; the TESTING build takes its key from PASSKEY_LICENSE_KEY.
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function privateKeyFromSeed(seedB64) {
  const seed = Buffer.from(seedB64.trim(), "base64");
  if (seed.length !== 32) throw new Error("the private key must be a 32-byte seed in base64");
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
}

export function newTestKey() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const seed = Buffer.from(privateKey.export({ format: "der", type: "pkcs8" })).subarray(-32).toString("base64");
  const publicKey = Buffer.from(createPublicKey(privateKey).export({ format: "der", type: "spki" })).subarray(-32).toString("base64");
  return { seed, publicKey };
}

export function issueLicense(seedB64, { plan, email, seats = 1, expires = null, id = null, issued = null }) {
  const l = { v: 1, id: id ?? "lic_" + randomBytes(9).toString("base64url"), plan, email, seats, issued: issued ?? Math.floor(Date.now() / 1000), expires };
  // The bytes that are signed. src/passkey.swift builds the same string.
  const msg = `passkey-license|v1|${l.id}|${l.plan}|${l.seats}|${l.email}|${l.issued}|${l.expires ?? "never"}`;
  l.sig = sign(null, Buffer.from(msg), privateKeyFromSeed(seedB64)).toString("base64");
  return l;
}

// node tests/test-license.mjs new-key                 prints "<seed> <public key>"
// node tests/test-license.mjs <plan> [seats] [expires YYYY-MM-DD] [id]   signs with TEST_SEED
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [what, seats, expires, id] = process.argv.slice(2);
  if (what === "new-key") {
    const k = newTestKey();
    console.log(`${k.seed} ${k.publicKey}`);
  } else {
    console.log(JSON.stringify(issueLicense(process.env.TEST_SEED, {
      plan: what, email: "test@example.com", seats: Number(seats || 1), id: id || null,
      expires: expires ? Math.floor(new Date(expires + "T23:59:59Z").getTime() / 1000) : null,
    })));
  }
}
