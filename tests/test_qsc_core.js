/* Run: node --test tests/test_qsc_core.js
 * Vectors generated with QSC-Node qsc.crypto.bip39_derivation.derive_keypair
 * and Transaction.get_signable_hash (2026-12-26). The phrase below is the
 * public all-zero-entropy test phrase; never fund it. */
"use strict";
const test = require("node:test");
const assert = require("node:assert");

global.window = global;
require("../src/qsc_wallet_web/static/assets/bip39.js");
require("../src/qsc_wallet_web/static/assets/qsc_pq.js");
const C = require("../src/qsc_wallet_web/static/assets/qsc_core.js");
const words = global.QSC_BIP39.words;
const PHRASE = "abandon ".repeat(23) + "art";

test("hash primitives match known vectors", () => {
  assert.strictEqual(C.bytesToHex(C.sha256(C.utf8("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.strictEqual(C.bytesToHex(C.shake256(new Uint8Array(0), 48)),
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd" +
    "75dc4ddd8c0f200cb05019d67b592f6");
  assert.strictEqual(C.bytesToHex(C.keccak512(new Uint8Array(0))),
    "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c" +
    "00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e");
});

test("mnemonic from zero entropy and checksum validation", () => {
  assert.strictEqual(C.entropyToMnemonic(words, new Uint8Array(32)), PHRASE);
  assert.deepStrictEqual(C.mnemonicToEntropy(words, PHRASE), new Uint8Array(32));
  assert.throws(() => C.mnemonicToEntropy(words, "abandon ".repeat(23) + "abandon"),
    /checksum/);
  assert.throws(() => C.mnemonicToEntropy(words, "notaword " + PHRASE), /24 words|word list/);
});

const VECTORS = {
  ml_dsa_44: {
    seed: "4de2f0006d8818b291fe286c62bcba976336a3604f6b0fa4368cb7a4aed8184a",
    pkPrefix: "58961efb04771c2abc96695866d61c6df226f5f2f457c82c1d94eeadb7c052bb",
    address: "Q154F092ad6Db8408FDA0EC87e3A8EF0AB727B8Fbf1CDeF8c8BE464B9c841199E93E6Cb3984C25534bE4416952493F2350a882583dC99C897dE085228170328c5"
  },
  ml_dsa_65: {
    seed: "269ebaa0355d11d88c498b17e212e947709dc1741a7b370be25601fc51ad91e6",
    pkPrefix: "4f70e8d994c980c74644953f01bc73b2a26eff03703912f4ce3cf6a1557323d0",
    address: "Q09A34bB7b37f9E9a302a0AD1Da18c6265455D9b8050D64ab2B0A26bf36665acD3AfD9Eb45a869A46b93ffB37351b7841bcED946502E6605BA1D324AE4B4fC29c"
  },
  ml_dsa_87: {
    seed: "d3bf441a45990a25d516054f2a7b387a54da5cf220c38ed7cac8e315f4500722",
    pkPrefix: "18f5b08173cc9388a1cb434fc850079b3c59c2ee9ca6e2752f73be28784b8c03",
    address: "Q3790782110723b7B384D27d95049B15dd75cc2Fef9463806EA6f55A5b6382FAeb42Ca949449F208de9cE956D692b2b0Ccf86BCCB8bA78cBB35bBA00fdAb36Ab9"
  },
  slh_dsa_sha2_256s: {
    seed: "b9fa3dc772c591ee72b8bdb4f8fc43731f3f3db18b8e320c72ce4abdb8d57e" +
          "3ccf6df7fd640ee2576457f3f5cbb64364d3f95236895c29507d627a1b2040cec2" +
          "111d17ecd0de0c01520ed4a652e84c6f179df0f87633a59e3dccfe41519505ca",
    pkPrefix: "111d17ecd0de0c01520ed4a652e84c6f179df0f87633a59e3dccfe41519505ca",
    address: "Q4016f8f30f2b76d2B0ddC4Ee8d527031B2Ab4c0607A2EC559BF92CD49931011a4c712FBd12788a772731Fb5f85365cE6c04E82DE5923E08F22A58E75F2Ace40C"
  }
};

for (const [scheme, vector] of Object.entries(VECTORS)) {
  test(`local derivation matches QSC-Node: ${scheme}`, async () => {
    const seed = await C.deriveSchemeSeed(words, PHRASE, scheme, 0, "");
    assert.strictEqual(C.bytesToHex(seed), vector.seed);
    const pair = global.QSCPQ.keygen(scheme, C.bytesToHex(seed));
    assert.ok(pair.publicKey.startsWith(vector.pkPrefix));
    assert.strictEqual(pair.secretKey.length / 2, C.SK_LEN[scheme]);
    const address = C.addressToString(C.addressFromPk(C.hexToBytes(pair.publicKey)));
    assert.strictEqual(address, vector.address);
    assert.deepStrictEqual(C.parseAddress(address), C.addressFromPk(C.hexToBytes(pair.publicKey)));
  });
}

test("index and BIP39 passphrase change the derived key", async () => {
  const seed = await C.deriveSchemeSeed(words, PHRASE, "ml_dsa_44", 7, "TREZOR");
  const pair = global.QSCPQ.keygen("ml_dsa_44", C.bytesToHex(seed));
  assert.ok(pair.publicKey.startsWith(
    "ee8ced9f34211c068646ba8bf4ee123ddad22d620b0ce366cce8ae1b026efd9b"));
  assert.strictEqual(
    C.addressToString(C.addressFromPk(C.hexToBytes(pair.publicKey))),
    "Q9c2ea32A8d896dBdD4E5855413D3bfA19D9fbD945Fd5Fa15A7126667747b4F33dbc41c0684e22fD9Ed3673E6eC792762126ECD092DA8fD898196BD7d86bB177D");
});

test("address checksum rejects a flipped mixed-case letter", () => {
  const good = VECTORS.ml_dsa_44.address;
  const bad = good.replace("F092", "f092");
  assert.throws(() => C.parseAddress(bad), /valid QSC address/);
  assert.ok(C.parseAddress(good.toLowerCase().replace("q", "Q")));
});

test("QSCW2 encryption roundtrip, wrong passphrase, old 200k read", async () => {
  const secret = "ab".repeat(64);
  const payload = await C.encryptSecret(secret, "correct horse battery staple");
  assert.strictEqual(C.isLegacyPayload(payload), false);
  const opened = await C.decryptSecret(payload, "correct horse battery staple");
  assert.strictEqual(opened.secret, secret);
  assert.strictEqual(opened.legacy, false);
  await assert.rejects(() => C.decryptSecret(payload, "wrong passphrase here"),
    /Wrong passphrase/);

  /* Historical 200k-iteration QSCW2 payload must still open. */
  const salt = new Uint8Array(16).fill(7);
  const nonce = new Uint8Array(12).fill(9);
  const material = await crypto.subtle.importKey(
    "raw", C.utf8("old passphrase 123"), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const body = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: C.utf8("QSCW2") },
    key, C.utf8(secret));
  const oldPayload = C.bytesToB64(C.concat(
    [C.utf8("QSCW2"), salt, nonce, new Uint8Array(body)]));
  assert.strictEqual(
    (await C.decryptSecret(oldPayload, "old passphrase 123")).secret, secret);
});

test("new QSCW2 writes open with Android/node 200k raw parameters; 600k NFKC still reads", async () => {
  const secret = "ef".repeat(64);
  const pass = "correct horse battery staple";
  const payload = await C.encryptSecret(secret, pass);
  const raw = C.b64ToBytes(payload);
  assert.strictEqual(new TextDecoder().decode(raw.subarray(0, 5)), "QSCW2");
  const salt = raw.subarray(5, 21);
  const nonce = raw.subarray(21, 33);
  const body = raw.subarray(33);
  /* Android WalletCipher.kt / node AESHelper.py: PBKDF2-HMAC-SHA256,
   * 200000 rounds, raw UTF-8 passphrase. */
  const material = await crypto.subtle.importKey(
    "raw", C.utf8(pass), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: C.utf8("QSCW2") }, key, body);
  assert.strictEqual(new TextDecoder().decode(plain), secret);

  /* 600k NFKC payload written by the earlier web build must still open. */
  const salt2 = new Uint8Array(16).fill(5);
  const nonce2 = new Uint8Array(12).fill(6);
  const material2 = await crypto.subtle.importKey(
    "raw", C.utf8(pass.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  const key2 = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt2, iterations: 600000, hash: "SHA-256" },
    material2, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const body2 = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce2, additionalData: C.utf8("QSCW2") },
    key2, C.utf8(secret));
  const strong = C.bytesToB64(C.concat(
    [C.utf8("QSCW2"), salt2, nonce2, new Uint8Array(body2)]));
  assert.strictEqual((await C.decryptSecret(strong, pass)).secret, secret);
});

test("legacy CTR payload is gated and flagged", async () => {
  const secret = "cd".repeat(64);
  const iv = new Uint8Array(16).fill(3);
  const key = await crypto.subtle.importKey(
    "raw", C.sha256(C.utf8("legacy pass")), { name: "AES-CTR" }, false, ["encrypt"]);
  const body = await crypto.subtle.encrypt(
    { name: "AES-CTR", counter: iv, length: 128 }, key, C.utf8(secret));
  const payload = C.bytesToB64(C.concat([iv, new Uint8Array(body)]));
  assert.strictEqual(C.isLegacyPayload(payload), true);
  await assert.rejects(() => C.decryptSecret(payload, "legacy pass"), /legacy/);
  const opened = await C.decryptSecret(payload, "legacy pass", { allowLegacy: true });
  assert.strictEqual(opened.secret, secret);
  assert.strictEqual(opened.legacy, true);
});

/* Prepared transfer fixture built by QSC-Node TransferTransaction.create:
 * amount 9007199254740993 shor (>2^53, catches Number precision loss),
 * fee 5000, nonce 7, version 2, scheme ml_dsa_44, to = bytes 0..63. */
const FIXTURE = {
  tx: "EIgnGqAKWJYe+wR3HCq8lmlYZtYcbfIm9fL0V8gsHZTurbfAUrtLhaLA++h1zCvCewuditrPKuddWqUh1MfP7C3AltE8h7BzzG8EqTSsn5LT3gEOisj+ygFCRvw01/Fa70XJbm44kdFqkiEbaJmANgOWlv+JvqBZW/diL7CvQj4MeEJwpHwXj0gTk1M9quL7ZNo4UiJ04KDbBac/22ZLi0oxdHiie6GMXTfIYlgHUjK558zfqmBsqmOxrznYEaX8m5cTKkvIDQGhgXObfk9DOBkU5l8Q813scbFB2XOibR6Zg/XElu2PqcnLqsXavih6IjY53e5aJM8Y5kZ3fdVTbrFLcXR48Jax1N35t5XQLCEiy0g6yWsDdVtIwm4Gw9DbRQY1nwNPyxlo+9sp7fSBhpfOXKXKdl+i/NurqCe3szMhLdcnUlfxoGeiytR8tj15dYvSKtyicC0At/TGe95jjwFYPBXjELuFBaYmwD979cah+pwPP00u8C2AojYEn2kvCOPoH3M2G482AgJmUOA0leHOdp/+Nt58XhkTy/mlCBxTsJ6A3KHUju2VJeReueTftLlLsrtE75M33m7qDmXUqPcpecwTjrNtrKbS3UhvZ/MBbj8i5AzbGGGhQPJfw7zQDZ+mgzoQ55rZykQ8D4TK56JtqLh3HPC3Omttyb5ctNkGgeBVT7avmoK2oqBYaNbsojqBYWdsCS8nuhspZq03LSr2VmaOaaxuPOjdF8yxdfw1Psla2sDCTZEn7o9xe5tUMnckczuQRpHkwjDZIhWohunpy/zndgPsFBcOu0v4QSnHKLAsomv7mexRa/YMGoECHQfMJJSVhRPBusBaAI13Oq4WouyZJZyxISgUgir3unVwz6D7oEqr6u5sNd+igRUUQlUP4DAE+Jd99GdI2Lh0KwKoaQN94kqNa823N5fcwfo88DbzEY8LNc/d4E6zeicIIiIecVHkJtz9DB7XzOQXSwnU3c4vkXjiGOk9m5euPZYZkLlROZQMCMMDs986iAgWEyVaWJcSx9dXUV0JzggGt3Ki60HY83GWLmlRFZfaw9QSahYCyg4c5F1CR/tliTr6qpC0MYLICRw4YW7hRsD7REC/oJNJiF5W/tbl1qxbpqC6LA6Lt5bIrZxCua2O3kMJoyQlc1SxRfF8xkBVgkCr92bipUqLP3qJMcS8yyAYwRZ3+Ov20PyQkbYH5iM2tcHtEoCxk3ifkM7FfeQsZS/7SInPGFmDPXlI8siQE7ArWKtlDDLKtvfWEvh654zFVuuLGCYfjwzHa9iT8l42dt6H49W/JpEdkRbzCbdIRzVVFsvdkeNv/dTMEpePvKvAbwPC0KfdHNE7FLp7n6KK9NwjqwelzGsnoRBpfC/OsZ51EMo89fO0rbRt4y4N5PcLZLxE1OCQvJyiaQb9B95r1VU8KbDNAviWqEwpmYeh8v9SK4nzsBIG7kPcvp5ZtB1tK8W1RDXTcJzvb/9YFozj8BCtaNC4OMiUs8LKXM8u5h9euNa8z+Juisw01vkmwvepNIK6YF3dqkmKnIn0iQrpyuChzrMGJPJvKI21h5d4rfVq7U3U4rPBPI13WqlhpJbHH0DelgLAHZuc55QyqkNFNsZ4/l4ALaI6tVpC6h9XPD8QJDf3pGSTal8sen6oRd3CunHdZvFrtAVn4M8id9/NKC3ndI5MVBkUlwR4TMxLi3em3RG0x6E0IqCdtqy7jmbg2VjHw608bwU/6WDIMjvQrywmLYyVdNcqRigHOkwKQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8SCIGAgICAgIAQgAIDiAIC",
  hash: "53eab2d380e40ded00aed26efb8ea72b72d326afab8c6aa086cb957e463d8ee82" +
        "d2d4746189d697666f5da5acc916ce56736221355a75830611a93660b04d161",
  chain_id: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
  from: VECTORS.ml_dsa_44.address
};

function fixtureIntent() {
  const pair = global.QSCPQ.keygen("ml_dsa_44", VECTORS.ml_dsa_44.seed);
  return {
    fromAddress: C.parseAddress(FIXTURE.from),
    publicKey: C.hexToBytes(pair.publicKey),
    scheme: "ml_dsa_44",
    toAddress: Uint8Array.from({ length: 64 }, (_, i) => i),
    amount: 9007199254740993n,
    feeCap: 5000n,
    expectedNonce: 7n,
    /* Explicit local-config override: the fixture chain is not mainnet. */
    expectedChainId: FIXTURE.chain_id
  };
}

test("prepared tx verification accepts the exact intended transfer", () => {
  const verified = C.verifyPreparedTransfer(FIXTURE, fixtureIntent());
  assert.strictEqual(verified.amount, 9007199254740993n);
  assert.strictEqual(verified.fee, 5000n);
  assert.strictEqual(verified.nonce, 7n);
  assert.strictEqual(C.bytesToHex(verified.hash), FIXTURE.hash);
});

test("prepared tx verification refuses substitutions", () => {
  const cases = [
    ["recipient", (i) => { i.toAddress = new Uint8Array(64).fill(9); }],
    ["amount off by one shor", (i) => { i.amount += 1n; }],
    ["fee above cap", (i) => { i.feeCap = 4999n; }],
    ["future nonce", (i) => { i.expectedNonce = 8n; }],
    ["wrong wallet", (i) => { i.publicKey = new Uint8Array(1312); }],
    ["wrong scheme", (i) => { i.scheme = "ml_dsa_65"; }]
  ];
  for (const [name, mutate] of cases) {
    const intent = fixtureIntent();
    mutate(intent);
    assert.throws(() => C.verifyPreparedTransfer(FIXTURE, intent),
      /Nothing was signed/, name);
  }
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, hash: "00".repeat(64) }, fixtureIntent()), /hash does not match/);
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, chain_id: "00".repeat(64) }, fixtureIntent()),
    /different chain/);
  const tampered = Buffer.from(FIXTURE.tx, "base64");
  tampered[tampered.length - 20] ^= 1;
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, tx: tampered.toString("base64") }, fixtureIntent()));
});

/* ---- PR#2 frontend hardening regressions ---- */

test("mainnet chain_id is pinned and required by default", () => {
  assert.strictEqual(C.MAINNET_CHAIN_ID,
    "696e20746865206d6964646c65206f6620657665727920646966666963756c747920" +
    "6c696573206f70706f7274756e697479d87c255152c7100a42ede40210c61c94574" +
    "087fe48ec18e3dc7778af7a0977f7");
  assert.strictEqual(C.MAINNET_CHAIN_ID.length, 164); /* 82 bytes */
  /* Without an explicit local-config override, the fixture (non-mainnet)
   * chain is refused even though its hash is self-consistent. */
  const intent = fixtureIntent();
  delete intent.expectedChainId;
  assert.throws(() => C.verifyPreparedTransfer(FIXTURE, intent),
    /different chain.*Nothing was signed/);
  /* A relay claiming mainnet while the tx is for another chain: refused. */
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, chain_id: C.MAINNET_CHAIN_ID }, fixtureIntent()),
    /different chain/);
  const verified = C.verifyPreparedTransfer(FIXTURE, fixtureIntent());
  assert.strictEqual(verified.version, 2);
  assert.strictEqual(verified.chainId, FIXTURE.chain_id);
  /* Fingerprint matches the relay definition: SHA-256(chain_id)[:16]. */
  assert.strictEqual(verified.chainFingerprint,
    require("node:crypto").createHash("sha256")
      .update(Buffer.from(FIXTURE.chain_id, "hex")).digest("hex").slice(0, 16));
  assert.strictEqual(C.chainFingerprint(C.MAINNET_CHAIN_ID), "291c321d4bb5bf7a");
});

test("envelope v1 downgrade and unknown versions are refused", () => {
  const raw = Buffer.from(FIXTURE.tx, "base64");
  assert.strictEqual(raw[raw.length - 1], 2); /* version field value */
  const v1 = Buffer.from(raw); v1[v1.length - 1] = 1;
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, tx: v1.toString("base64") }, fixtureIntent()),
    /version 1 envelope.*Nothing was signed/);
  const v3 = Buffer.from(raw); v3[v3.length - 1] = 3;
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, tx: v3.toString("base64") }, fixtureIntent()),
    /unknown version/);
});

test("duplicate protobuf scalar fields are refused", () => {
  const raw = Buffer.from(FIXTURE.tx, "base64");
  /* Append a second fee field (tag 0x10, value 1): last-wins would hide it. */
  const dupFee = Buffer.concat([raw, Buffer.from([0x10, 0x01])]);
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, tx: dupFee.toString("base64") }, fixtureIntent()),
    /duplicate fields.*Nothing was signed/);
  /* Append a second version field (tag varint 0x88 0x02, value 2). */
  const dupVersion = Buffer.concat([raw, Buffer.from([0x88, 0x02, 0x02])]);
  assert.throws(() => C.verifyPreparedTransfer(
    { ...FIXTURE, tx: dupVersion.toString("base64") }, fixtureIntent()),
    /duplicate fields/);
  assert.throws(() => C.decodeTransferTx(dupFee), /duplicate fields/);
});

test("blank-fee cap comes from local constants only", () => {
  assert.strictEqual(C.blankFeeCap(1500000000n), 10000000n); /* 1.5 QSC -> 0.01 */
  assert.strictEqual(C.blankFeeCap(100000000000n), 10000000n); /* never above 0.01 */
  assert.strictEqual(C.blankFeeCap(10000000n), 1000000n); /* tiny: 0.001 floor */
  assert.strictEqual(C.blankFeeCap(100000000n), 5000000n); /* 0.1 QSC -> 5% */
  assert.ok(C.blankFeeCap(10n ** 18n) <= C.BLANK_FEE_CAP_MAX);
});

test("QSCW3 is explicitly unsupported, never legacy", async () => {
  const payload = C.bytesToB64(C.concat(
    [C.utf8("QSCW3"), new Uint8Array(16).fill(1),
     new Uint8Array(12).fill(2), new Uint8Array(32).fill(3)]));
  assert.strictEqual(C.isUnsupportedPayload(payload), true);
  assert.strictEqual(C.isLegacyPayload(payload), false);
  await assert.rejects(
    () => C.decryptSecret(payload, "any passphrase 123", { allowLegacy: true }),
    /QSCW3 wallet file.*does not support/);
});

test("encryptSecret refuses short passphrases at the core", async () => {
  await assert.rejects(() => C.encryptSecret("ab".repeat(32), "short"),
    /at least 12 characters/);
  await assert.rejects(() => C.encryptSecret("ab".repeat(32), ""),
    /at least 12 characters/);
});

test("200k vault with raw-UTF8 decomposed passphrase opens via fallback", async () => {
  const secret = "ef".repeat(64);
  const decomposed = "cafe\u0301 passphrase 123"; /* NFKC would compose \u00e9 */
  assert.notStrictEqual(decomposed.normalize("NFKC"), decomposed);
  const salt = new Uint8Array(16).fill(11);
  const nonce = new Uint8Array(12).fill(13);
  const material = await crypto.subtle.importKey(
    "raw", C.utf8(decomposed), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const body = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: C.utf8("QSCW2") },
    key, C.utf8(secret));
  const payload = C.bytesToB64(C.concat(
    [C.utf8("QSCW2"), salt, nonce, new Uint8Array(body)]));
  assert.strictEqual((await C.decryptSecret(payload, decomposed)).secret, secret);
});

test("expected txhash is local, v2-sized, and signature-bound", () => {
  const verified = C.verifyPreparedTransfer(FIXTURE, fixtureIntent());
  const sig = new Uint8Array(2420).fill(7);
  const hash = C.expectedTxHash(verified.tx, sig);
  assert.strictEqual(hash.length, 64);
  assert.strictEqual(C.isValidTxHash(C.bytesToHex(hash)), true);
  assert.strictEqual(C.isValidTxHash("deadbeef"), false);
  assert.strictEqual(C.isValidTxHash(""), false);
  assert.strictEqual(C.isValidTxHash(undefined), false);
  const other = new Uint8Array(2420).fill(8);
  assert.notStrictEqual(C.bytesToHex(C.expectedTxHash(verified.tx, other)),
    C.bytesToHex(hash));
  /* Deterministic for the same signed tx. */
  assert.strictEqual(C.bytesToHex(C.expectedTxHash(verified.tx, sig)),
    C.bytesToHex(hash));
});
