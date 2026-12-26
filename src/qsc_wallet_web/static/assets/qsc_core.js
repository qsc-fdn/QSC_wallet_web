/* QSC wallet core: local derivation, address binding, tx verification.
 *
 * Everything secret happens here, in the browser. The relay never sees a
 * mnemonic, a BIP39 passphrase, a seed, or a secret key, and a prepared
 * transaction is decoded and checked field by field before it is signed.
 *
 * Derivation rule V1 (must match qsc.crypto.bip39_derivation in QSC-Node,
 * which the Android wallet also uses; never change the tags or sizes):
 *   bip39 seed  = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+passphrase, 2048)
 *   wallet seed = SHAKE256("QSC-BIP39-SEED-V1" || index_be32 || bip39 seed, 48)
 *   ML-DSA seed = SHA-256("QSC-BIP39-ML-DSA-V1" || scheme_id || wallet seed)
 *   SLH-DSA seed= SHAKE256("QSC-BIP39-SLH-DSA-V1" || scheme_id || wallet seed, 96)
 * Address: Keccak-512("QSC-ADDR-v1" || public_key), Q + hex, QIP-55 casing.
 */
(function (global) {
  "use strict";

  var SCHEME_ID = {
    slh_dsa_sha2_256s: 2,
    ml_dsa_44: 3,
    ml_dsa_65: 4,
    ml_dsa_87: 5
  };
  var PK_LEN = { slh_dsa_sha2_256s: 64, ml_dsa_44: 1312, ml_dsa_65: 1952, ml_dsa_87: 2592 };
  var SK_LEN = { slh_dsa_sha2_256s: 128, ml_dsa_44: 2560, ml_dsa_65: 4032, ml_dsa_87: 4896 };

  /* Pinned mainnet chain_id (82 bytes, verified against mainnet genesis).
   * A prepared transaction is only signed for exactly this chain unless the
   * caller passes intent.expectedChainId from local/build-time config
   * (devnet builds). A relay-supplied chain_id is never trusted on its own:
   * it must equal the pin, or signing is refused. This stops a lying relay
   * harvesting signatures replayable on another chain. */
  var MAINNET_CHAIN_ID =
    "696e20746865206d6964646c65206f6620657665727920646966666963756c747920" +
    "6c696573206f70706f7274756e697479d87c255152c7100a42ede40210c61c94574" +
    "087fe48ec18e3dc7778af7a0977f7";

  /* Blank-fee cap, from local constants only (never relay base_fee/size,
   * which a lying relay could inflate to raise its own cap). 0.01 QSC is
   * orders of magnitude above a plausible base_fee*signed_size for these
   * schemes, while bounding blank-fee loss; small payments are further
   * bounded to 5% of the amount, with a 0.001 QSC floor so a tiny payment
   * can still pay a real network fee. A user-entered fee cap is unchanged. */
  var BLANK_FEE_CAP_MAX = 10000000n; /* 0.01 QSC in shor */
  var BLANK_FEE_CAP_MIN = 1000000n;  /* 0.001 QSC in shor */
  function blankFeeCap(amountShor) {
    var amount = BigInt(amountShor);
    var byAmount = amount / 20n; /* 5% */
    var cap = byAmount > BLANK_FEE_CAP_MIN ? byAmount : BLANK_FEE_CAP_MIN;
    return cap > BLANK_FEE_CAP_MAX ? BLANK_FEE_CAP_MAX : cap;
  }

  function normalizeChainId(value) {
    var s = String(value || "").trim().replace(/^0x/i, "").toLowerCase();
    return /^[0-9a-f]+$/.test(s) && s.length % 2 === 0 ? s : "";
  }

  /* Short human-checkable fingerprint of a chain_id for the confirm screen.
   * Same definition as the relay's chain_id_fingerprint (app.py):
   * SHA-256(chain_id) first 16 hex chars, so the confirm screen can be
   * compared against /api/config. (It previously showed a truncated
   * chain_id, a different value under the same name.) */
  function chainFingerprint(chainIdHex) {
    var s = normalizeChainId(chainIdHex);
    if (!s) return "";
    return bytesToHex(sha256(hexToBytes(s))).slice(0, 16);
  }

  /* v2 txhash is Keccak-512: 64 bytes, 128 hex chars. */
  function isValidTxHash(value) {
    return /^[0-9a-fA-F]{128}$/.test(String(value || "").trim().replace(/^0x/i, ""));
  }

  /* ---------------- byte helpers ---------------- */

  function hexToBytes(hex) {
    var s = String(hex || "").replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]*$/.test(s) || s.length % 2) throw new Error("invalid hex");
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += ("0" + bytes[i].toString(16)).slice(-2);
    return s;
  }

  function concat(parts) {
    var len = 0;
    parts.forEach(function (p) { len += p.length; });
    var out = new Uint8Array(len);
    var at = 0;
    parts.forEach(function (p) { out.set(p, at); at += p.length; });
    return out;
  }

  function utf8(text) { return new TextEncoder().encode(String(text)); }

  function equalBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function u32be(n) {
    var out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n >>> 0, false);
    return out;
  }

  function u64be(n) {
    var v = BigInt(n);
    if (v < 0n || v > 0xffffffffffffffffn) throw new Error("value out of uint64 range");
    var out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, v, false);
    return out;
  }

  function b64ToBytes(text) {
    var bin = atob(String(text || ""));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }

  /* ---------------- SHA-256 (sync; WebCrypto is async-only) ---------------- */

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256(data) {
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var bitLen = data.length * 8;
    var padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[data.length] = 0x80;
    var view = new DataView(padded.buffer);
    view.setUint32(padded.length - 4, bitLen >>> 0, false);
    view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);
    var w = new Uint32Array(64);
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (var block = 0; block < padded.length; block += 64) {
      var i;
      for (i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4, false);
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) | 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    var out = new Uint8Array(32);
    var outView = new DataView(out.buffer);
    for (var j = 0; j < 8; j++) outView.setUint32(j * 4, h[j] >>> 0, false);
    return out;
  }

  /* ---------------- Keccak-f1600 sponge (SHAKE256, Keccak-512) ---------------- */

  var KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];
  var KECCAK_ROT = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41,
    45, 15, 21, 8, 18, 2, 61, 56, 14
  ];
  /* Pi step destination lane for source lane x + 5y: y + 5 * ((2x + 3y) % 5). */
  var KECCAK_PI = [];
  for (var piY = 0; piY < 5; piY++) {
    for (var piX = 0; piX < 5; piX++) {
      KECCAK_PI[piX + 5 * piY] = piY + 5 * ((2 * piX + 3 * piY) % 5);
    }
  }
  var MASK64 = 0xffffffffffffffffn;

  function keccakF(state) {
    for (var round = 0; round < 24; round++) {
      var c = new Array(5), d = new Array(5), b = new Array(25);
      var x, y;
      for (x = 0; x < 5; x++) {
        c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
      }
      for (x = 0; x < 5; x++) {
        var rot = c[(x + 1) % 5];
        d[x] = c[(x + 4) % 5] ^ (((rot << 1n) | (rot >> 63n)) & MASK64);
      }
      for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) state[x + 5 * y] ^= d[x];
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          var lane = state[x + 5 * y];
          var r = BigInt(KECCAK_ROT[x + 5 * y]);
          b[KECCAK_PI[x + 5 * y]] = r === 0n ? lane
            : (((lane << r) | (lane >> (64n - r))) & MASK64);
        }
      }
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          state[x + 5 * y] = b[x + 5 * y] ^
            ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]) & MASK64;
        }
      }
      state[0] ^= KECCAK_RC[round];
    }
  }

  function keccakSponge(rate, suffix, data, outLen) {
    var state = new Array(25).fill(0n);
    var offset = 0;
    function absorbBlock(block) {
      for (var i = 0; i < block.length; i++) {
        state[(i >> 3)] ^= BigInt(block[i]) << BigInt((i & 7) * 8);
      }
      keccakF(state);
    }
    while (offset + rate <= data.length) {
      absorbBlock(data.subarray(offset, offset + rate));
      offset += rate;
    }
    var last = new Uint8Array(rate);
    last.set(data.subarray(offset));
    last[data.length - offset] = suffix;
    last[rate - 1] |= 0x80;
    absorbBlock(last);
    var out = new Uint8Array(outLen);
    var produced = 0;
    while (produced < outLen) {
      for (var i = 0; i < rate && produced < outLen; i++) {
        out[produced++] = Number((state[i >> 3] >> BigInt((i & 7) * 8)) & 0xffn);
      }
      if (produced < outLen) keccakF(state);
    }
    return out;
  }

  function shake256(data, outLen) { return keccakSponge(136, 0x1f, data, outLen); }
  /* Legacy Keccak-512 (pre-standard padding), as QSC addresses/txs use. */
  function keccak512(data) { return keccakSponge(72, 0x01, data, 64); }

  /* ---------------- addresses ---------------- */

  function addressFromPk(pk) {
    return keccak512(concat([utf8("QSC-ADDR-v1"), pk]));
  }

  function addressToString(address) {
    var hex = bytesToHex(address);
    var checksum = shake256(utf8(hex), 64);
    var out = "Q";
    for (var i = 0; i < hex.length; i++) {
      var ch = hex[i];
      if (ch >= "a" && ch <= "f") {
        var nibble = i % 2 === 0 ? checksum[i >> 1] >> 4 : checksum[i >> 1] & 0x0f;
        if (nibble >= 8) ch = ch.toUpperCase();
      }
      out += ch;
    }
    return out;
  }

  /* Parse a Q address exactly as the node does, including the QIP-55
   * mixed-case checksum. Returns 64 address bytes or throws. */
  function parseAddress(text) {
    var value = String(text || "").trim();
    if (value.charAt(0) !== "Q" || value.length !== 129) {
      throw new Error("Enter a valid QSC address.");
    }
    var hexPart = value.slice(1);
    var address = hexToBytes(hexPart);
    if (address.length !== 64) throw new Error("Enter a valid QSC address.");
    if (hexPart !== hexPart.toLowerCase() && hexPart !== hexPart.toUpperCase() &&
        value !== addressToString(address)) {
      throw new Error("Enter a valid QSC address.");
    }
    return address;
  }

  function schemeFromPk(pk) {
    for (var name in PK_LEN) if (PK_LEN[name] === pk.length) return name;
    return "";
  }

  /* ---------------- BIP39 + QSC derivation V1 ---------------- */

  function normalizeMnemonic(phrase) {
    return String(phrase || "").normalize("NFKD").split(/\s+/).filter(Boolean).join(" ");
  }

  function entropyToMnemonic(words, entropy) {
    if (!entropy || entropy.length !== 32) throw new Error("entropy must be 32 bytes");
    var bits = 0n;
    for (var i = 0; i < 32; i++) bits = (bits << 8n) | BigInt(entropy[i]);
    bits = (bits << 8n) | BigInt(sha256(entropy)[0]);
    var out = [];
    for (var pos = 23; pos >= 0; pos--) {
      out.push(words[Number((bits >> BigInt(11 * pos)) & 0x7ffn)]);
    }
    return out.join(" ");
  }

  function mnemonicToEntropy(words, phrase) {
    var normalized = normalizeMnemonic(phrase);
    var list = normalized ? normalized.split(" ") : [];
    if (list.length !== 24) throw new Error("A recovery phrase must have 24 words.");
    var index = {};
    words.forEach(function (word, i) { index[word] = i; });
    var bits = 0n;
    list.forEach(function (word, pos) {
      if (!(word in index)) {
        throw new Error("Word " + (pos + 1) + " is not in the BIP39 word list.");
      }
      bits = (bits << 11n) | BigInt(index[word]);
    });
    var checksum = Number(bits & 0xffn);
    var entropyInt = bits >> 8n;
    var entropy = new Uint8Array(32);
    for (var i = 31; i >= 0; i--) {
      entropy[i] = Number(entropyInt & 0xffn);
      entropyInt >>= 8n;
    }
    if (sha256(entropy)[0] !== checksum ||
        entropyToMnemonic(words, entropy) !== normalized) {
      throw new Error("The recovery phrase checksum is not valid.");
    }
    return entropy;
  }

  function generateMnemonic(words) {
    var entropy = new Uint8Array(32);
    global.crypto.getRandomValues(entropy);
    var phrase = entropyToMnemonic(words, entropy);
    entropy.fill(0);
    return phrase;
  }

  async function mnemonicToSeed(phrase, passphrase) {
    var normalized = normalizeMnemonic(phrase);
    var salt = "mnemonic" + String(passphrase || "").normalize("NFKD");
    var material = await global.crypto.subtle.importKey(
      "raw", utf8(normalized), "PBKDF2", false, ["deriveBits"]);
    var bits = await global.crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: utf8(salt), iterations: 2048, hash: "SHA-512" },
      material, 512);
    return new Uint8Array(bits);
  }

  function walletSeed(bip39Seed, index) {
    if (!bip39Seed || bip39Seed.length !== 64) throw new Error("BIP39 seed must be 64 bytes");
    if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
      throw new Error("Key index must be between 0 and 4294967295.");
    }
    return shake256(concat([utf8("QSC-BIP39-SEED-V1"), u32be(index), bip39Seed]), 48);
  }

  function schemeSeed(walletSeedBytes, scheme) {
    if (!(scheme in SCHEME_ID)) throw new Error("unsupported signature scheme");
    if (!walletSeedBytes || walletSeedBytes.length !== 48) {
      throw new Error("QSC wallet seed must be 48 bytes");
    }
    var id = new Uint8Array([SCHEME_ID[scheme]]);
    if (scheme === "slh_dsa_sha2_256s") {
      return shake256(concat([utf8("QSC-BIP39-SLH-DSA-V1"), id, walletSeedBytes]), 96);
    }
    return sha256(concat([utf8("QSC-BIP39-ML-DSA-V1"), id, walletSeedBytes]));
  }

  /* Derive the scheme seed locally. The caller expands it to a key pair with
   * the vendored signer (QSCPQ.keygen); the seed never leaves the device.
   * The ML-DSA seed hash runs in WebCrypto (native, constant-time) rather
   * than the plain-JS SHA-256 below; SHAKE has no WebCrypto form. */
  async function deriveSchemeSeed(words, phrase, scheme, index, passphrase) {
    mnemonicToEntropy(words, phrase);
    if (!(scheme in SCHEME_ID)) throw new Error("unsupported signature scheme");
    var seed = await mnemonicToSeed(phrase, passphrase);
    var wallet = walletSeed(seed, index);
    seed.fill(0);
    var id = new Uint8Array([SCHEME_ID[scheme]]);
    var out;
    if (scheme === "slh_dsa_sha2_256s") {
      out = shake256(concat([utf8("QSC-BIP39-SLH-DSA-V1"), id, wallet]), 96);
    } else {
      out = new Uint8Array(await global.crypto.subtle.digest(
        "SHA-256", concat([utf8("QSC-BIP39-ML-DSA-V1"), id, wallet])));
    }
    wallet.fill(0);
    return out;
  }

  /* ---------------- vault encryption (QSCW2) ----------------
   * The format carries no parameters, so new writes must use exactly the
   * parameters the Android wallet and the node read: PBKDF2-HMAC-SHA256,
   * 200000 rounds, raw UTF-8 passphrase (WalletCipher.kt / AESHelper.py).
   * Reads also accept the 600k-round NFKC payloads written by an earlier
   * web build, and 200k NFKC, so no existing vault stops opening. Legacy
   * AES-CTR payloads (unauthenticated, key = SHA-256(passphrase)) are read
   * only when the caller explicitly allows it, and are reported via
   * `legacy: true`. */

  var QSCW2_MAGIC = utf8("QSCW2");
  var QSCW3_MAGIC = utf8("QSCW3");
  /* New writes: same as Android/node so backups open in both. */
  var PBKDF2_COMPAT = 200000;
  /* Written by an earlier web build; read only. */
  var PBKDF2_STRONG = 600000;
  var MIN_PASSPHRASE_LEN = 12;

  async function vaultKey(passphrase, salt, iterations, usages, rawUtf8) {
    /* New writes use the raw UTF-8 passphrase like Android/node; NFKC is
     * only for the historical 600k web payloads (see decryptSecret). */
    var text = rawUtf8 ? String(passphrase) : String(passphrase).normalize("NFKC");
    var material = await global.crypto.subtle.importKey(
      "raw", utf8(text), "PBKDF2", false, ["deriveKey"]);
    return global.crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: salt, iterations: iterations, hash: "SHA-256" },
      material, { name: "AES-GCM", length: 256 }, false, usages);
  }

  async function encryptSecret(hexSecret, passphrase) {
    if (!passphrase || String(passphrase).length < MIN_PASSPHRASE_LEN) {
      throw new Error("Use a passphrase of at least 12 characters.");
    }
    var salt = new Uint8Array(16);
    var nonce = new Uint8Array(12);
    global.crypto.getRandomValues(salt);
    global.crypto.getRandomValues(nonce);
    var key = await vaultKey(passphrase, salt, PBKDF2_COMPAT, ["encrypt"], true);
    var body = await global.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: QSCW2_MAGIC },
      key, utf8(hexSecret));
    return bytesToB64(concat([QSCW2_MAGIC, salt, nonce, new Uint8Array(body)]));
  }

  /* QSCW3 (node/Android) is recognised explicitly and refused: it must
   * never fall through to the unauthenticated legacy-CTR path. */
  function isUnsupportedPayload(payload) {
    try {
      var raw = b64ToBytes(payload);
      return equalBytes(raw.subarray(0, 5), QSCW3_MAGIC);
    } catch (e) {
      return false;
    }
  }

  function isLegacyPayload(payload) {
    try {
      var raw = b64ToBytes(payload);
      return !equalBytes(raw.subarray(0, 5), QSCW2_MAGIC) &&
        !equalBytes(raw.subarray(0, 5), QSCW3_MAGIC);
    } catch (e) {
      return false;
    }
  }

  async function decryptSecret(payload, passphrase, options) {
    var allowLegacy = !!(options && options.allowLegacy);
    if (!payload || !passphrase) throw new Error("Wrong passphrase or damaged key.");
    var raw;
    try { raw = b64ToBytes(payload); } catch (e) {
      throw new Error("Wrong passphrase or damaged key.");
    }
    if (equalBytes(raw.subarray(0, 5), QSCW3_MAGIC)) {
      throw new Error("This is a QSCW3 wallet file, which this wallet does not " +
        "support yet. Open it in the app that created it and export the secret " +
        "key or recovery phrase instead.");
    }
    if (equalBytes(raw.subarray(0, 5), QSCW2_MAGIC)) {
      var body = raw.subarray(5);
      if (body.length < 16 + 12 + 16) throw new Error("Wrong passphrase or damaged key.");
      var salt = body.subarray(0, 16);
      var nonce = body.subarray(16, 28);
      var ciphertext = body.subarray(28);
      /* 200k raw UTF-8 (Android, node, and new writes) first, then the
       * historical 600k NFKC and 200k NFKC web payloads. */
      var attempts = [
        { iterations: PBKDF2_COMPAT, rawUtf8: true },
        { iterations: PBKDF2_STRONG, rawUtf8: false },
        { iterations: PBKDF2_COMPAT, rawUtf8: false }
      ];
      for (var i = 0; i < attempts.length; i++) {
        try {
          var key = await vaultKey(passphrase, salt, attempts[i].iterations,
            ["decrypt"], attempts[i].rawUtf8);
          var plain = await global.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, additionalData: QSCW2_MAGIC }, key, ciphertext);
          return { secret: new TextDecoder().decode(plain), legacy: false };
        } catch (e) { /* try the next historical form */ }
      }
      throw new Error("Wrong passphrase or damaged key.");
    }
    if (!allowLegacy) {
      throw new Error("This is a legacy wallet file. Confirm the warning to import it.");
    }
    if (raw.length < 17) throw new Error("Wrong passphrase or damaged key.");
    var legacyKey = await global.crypto.subtle.importKey(
      "raw", sha256(utf8(passphrase)), { name: "AES-CTR" }, false, ["decrypt"]);
    var legacyPlain = await global.crypto.subtle.decrypt(
      { name: "AES-CTR", counter: raw.subarray(0, 16), length: 128 },
      legacyKey, raw.subarray(16));
    return { secret: new TextDecoder().decode(legacyPlain), legacy: true };
  }

  /* ---------------- prepared-transaction verification ----------------
   * Decode the relay's protobuf transfer and check every field against the
   * user's intent, then recompute the signable hash. Signing is refused on
   * any mismatch. Field numbers: qsc.proto Transaction / Transaction.Transfer.
   * Signable hash (QSC-Node Transaction.get_signable_hash):
   *   hash_version("QSC-TX-V2" || chain_id || 0x01 || version_be32 ||
   *                nonce_be64 || hash_version(payload) || scheme_id_be32)
   *   payload = master_addr || fee_be64 || message_data ||
   *             (addr_to || amount_be64)*
   *   hash_version: version >= 2 -> Keccak-512, else SHA-256. */

  function readVarint(bytes, at) {
    var value = 0n;
    var shift = 0n;
    while (at < bytes.length) {
      var byte = bytes[at++];
      value |= BigInt(byte & 0x7f) << shift;
      if (!(byte & 0x80)) return { value: value, next: at };
      shift += 7n;
      if (shift > 70n) throw new Error("malformed transaction");
    }
    throw new Error("malformed transaction");
  }

  function decodeFields(bytes) {
    var fields = [];
    var at = 0;
    while (at < bytes.length) {
      var tag = readVarint(bytes, at);
      at = tag.next;
      var number = Number(tag.value >> 3n);
      var wire = Number(tag.value & 7n);
      if (number <= 0) throw new Error("malformed transaction");
      if (wire === 0) {
        var v = readVarint(bytes, at);
        at = v.next;
        fields.push({ number: number, wire: wire, value: v.value });
      } else if (wire === 2) {
        var len = readVarint(bytes, at);
        at = len.next;
        var size = Number(len.value);
        if (size < 0 || at + size > bytes.length) throw new Error("malformed transaction");
        fields.push({ number: number, wire: wire, bytes: bytes.subarray(at, at + size) });
        at += size;
      } else if (wire === 5) {
        if (at + 4 > bytes.length) throw new Error("malformed transaction");
        fields.push({ number: number, wire: wire, bytes: bytes.subarray(at, at + 4) });
        at += 4;
      } else if (wire === 1) {
        if (at + 8 > bytes.length) throw new Error("malformed transaction");
        fields.push({ number: number, wire: wire, bytes: bytes.subarray(at, at + 8) });
        at += 8;
      } else {
        throw new Error("malformed transaction");
      }
    }
    return fields;
  }

  function decodeTransferTx(txBytes) {
    var tx = {
      masterAddr: new Uint8Array(0), fee: 0n, publicKey: null, signature: null,
      nonce: 0n, txHash: null, version: 0, schemeId: 0, transfer: null,
      unknownFields: []
    };
    /* Every top-level field here is scalar (non-repeated). A duplicate is
     * rejected outright: last-wins decoding would let the bytes we verify
     * differ from what another parser (e.g. the node) reads. Wrong wire
     * types are likewise malformed, not coerced. */
    var seen = {};
    decodeFields(txBytes).forEach(function (field) {
      if (seen[field.number]) {
        throw new Error("prepared transaction has duplicate fields");
      }
      seen[field.number] = true;
      function needWire(wire) {
        if (field.wire !== wire) throw new Error("malformed transaction");
      }
      switch (field.number) {
        case 1: needWire(2); tx.masterAddr = field.bytes; break;
        case 2: needWire(0); tx.fee = field.value; break;
        case 3: needWire(2); tx.publicKey = field.bytes; break;
        case 4: needWire(2); tx.signature = field.bytes; break;
        case 5: needWire(0); tx.nonce = field.value; break;
        case 6: needWire(2); tx.txHash = field.bytes; break;
        case 7: needWire(2); tx.transfer = field.bytes; break;
        case 32: needWire(0); tx.schemeId = Number(field.value); break;
        case 33: needWire(0); tx.version = Number(field.value); break;
        default: tx.unknownFields.push(field.number);
      }
    });
    if (!tx.transfer) throw new Error("prepared transaction is not a transfer");
    var transfer = { addrsTo: [], amounts: [], messageData: new Uint8Array(0) };
    var seenMessageData = false;
    decodeFields(tx.transfer).forEach(function (field) {
      if (field.number === 1) {
        if (field.wire !== 2) throw new Error("malformed transaction");
        transfer.addrsTo.push(field.bytes);
      } else if (field.number === 2) {
        if (field.wire === 2) { /* packed repeated uint64 */
          var at = 0;
          while (at < field.bytes.length) {
            var v = readVarint(field.bytes, at);
            transfer.amounts.push(v.value);
            at = v.next;
          }
        } else if (field.wire === 0) transfer.amounts.push(field.value);
        else throw new Error("malformed transaction");
      } else if (field.number === 3) {
        if (field.wire !== 2) throw new Error("malformed transaction");
        if (seenMessageData) {
          throw new Error("prepared transaction has duplicate fields");
        }
        seenMessageData = true;
        transfer.messageData = field.bytes;
      } else throw new Error("prepared transaction has unexpected transfer fields");
    });
    tx.transfer = transfer;
    return tx;
  }

  function hashForVersion(data, version) {
    return version >= 2 ? keccak512(data) : sha256(data);
  }

  function payloadHash(tx) {
    var payloadParts = [tx.masterAddr, u64be(tx.fee), tx.transfer.messageData];
    tx.transfer.addrsTo.forEach(function (addr, i) {
      payloadParts.push(addr, u64be(tx.transfer.amounts[i]));
    });
    return hashForVersion(concat(payloadParts), tx.version);
  }

  function signableHash(tx, chainId) {
    var parts = [utf8("QSC-TX-V2"), chainId, new Uint8Array([1])];
    if (tx.version) parts.push(u32be(tx.version));
    parts.push(u64be(tx.nonce), payloadHash(tx));
    if (tx.schemeId) parts.push(u32be(tx.schemeId));
    return hashForVersion(concat(parts), tx.version);
  }

  /* Expected txhash of the signed v2 transfer, computed locally exactly as
   * QSC-Node Transaction.generate_txhash does for a versioned, scheme-tagged
   * envelope: Keccak-512(payload_hash || signature || public_key ||
   * nonce_be64 || scheme_id_be32 || version_be32). The relay's claimed
   * txhash must equal this; anything else is not our transaction. */
  function expectedTxHash(tx, signature) {
    if (!tx || tx.version !== 2 || !tx.schemeId || !tx.publicKey || !signature) {
      throw new Error("cannot compute txhash for this transaction");
    }
    return keccak512(concat([
      payloadHash(tx), signature, tx.publicKey,
      u64be(tx.nonce), u32be(tx.schemeId), u32be(tx.version)
    ]));
  }

  /* intent: {fromAddress, publicKey, scheme, toAddress, amount (BigInt),
   *          feeCap (BigInt), expectedNonce (BigInt or null),
   *          expectedChainId (hex, optional: local/build-time config only;
   *          defaults to the pinned MAINNET_CHAIN_ID)}
   * prepared: {tx (base64), hash (hex), chain_id (hex), nonce, fee, from}
   * Returns the decoded, verified facts for the confirm screen. Throws on
   * any mismatch; the caller must not sign when this throws. Only envelope
   * version 2 is signed; version 1 is a refused downgrade. */
  function verifyPreparedTransfer(prepared, intent) {
    function fail(message) { throw new Error(message); }
    if (!prepared || !prepared.tx || !prepared.hash || !prepared.chain_id) {
      fail("The relay returned an incomplete transaction. Nothing was signed.");
    }
    var expectedChainId = normalizeChainId(
      (intent && intent.expectedChainId) || MAINNET_CHAIN_ID);
    if (!expectedChainId) {
      fail("This wallet is configured for an invalid chain. Nothing was signed.");
    }
    var claimedChainId = normalizeChainId(prepared.chain_id);
    if (!claimedChainId || claimedChainId.length < 64 || claimedChainId.length > 512) {
      fail("The relay returned an invalid chain id. Nothing was signed.");
    }
    if (claimedChainId !== expectedChainId) {
      fail("The prepared transaction is for a different chain than this " +
        "wallet is configured for. Nothing was signed.");
    }
    var chainId = hexToBytes(claimedChainId);
    var tx;
    try {
      tx = decodeTransferTx(b64ToBytes(prepared.tx));
    } catch (e) {
      var why = String((e && e.message) || "");
      if (/duplicate fields/.test(why)) {
        fail("The prepared transaction has duplicate fields. Nothing was signed.");
      }
      if (/unexpected transfer fields/.test(why)) {
        fail("The prepared transaction has unexpected fields. Nothing was signed.");
      }
      if (/not a transfer/.test(why)) {
        fail("The prepared transaction is not a transfer. Nothing was signed.");
      }
      fail("The prepared transaction is malformed. Nothing was signed.");
    }
    if (tx.unknownFields.length) {
      fail("The prepared transaction has unexpected fields. Nothing was signed.");
    }
    if (tx.masterAddr.length) {
      fail("The prepared transaction spends from another account. Nothing was signed.");
    }
    if (!tx.publicKey || !equalBytes(tx.publicKey, intent.publicKey)) {
      fail("The prepared transaction is not for this wallet. Nothing was signed.");
    }
    if (tx.signature && tx.signature.length) {
      fail("The prepared transaction is already signed. Nothing was signed.");
    }
    if (tx.version === 1) {
      fail("The prepared transaction uses the old version 1 envelope, which " +
        "this wallet refuses to sign. Nothing was signed.");
    }
    if (tx.version !== 2) {
      fail("The prepared transaction has an unknown version. Nothing was signed.");
    }
    if (tx.schemeId !== SCHEME_ID[intent.scheme]) {
      fail("The prepared transaction names the wrong signature scheme. Nothing was signed.");
    }
    if (tx.transfer.addrsTo.length !== 1 || tx.transfer.amounts.length !== 1) {
      fail("The prepared transaction does not have exactly one payment. Nothing was signed.");
    }
    if (tx.transfer.messageData.length) {
      fail("The prepared transaction carries unexpected data. Nothing was signed.");
    }
    if (!equalBytes(tx.transfer.addrsTo[0], intent.toAddress)) {
      fail("The prepared transaction pays a different address. Nothing was signed.");
    }
    if (tx.transfer.amounts[0] !== BigInt(intent.amount)) {
      fail("The prepared transaction pays a different amount. Nothing was signed.");
    }
    if (tx.fee > BigInt(intent.feeCap)) {
      fail("The prepared fee is above your limit. Nothing was signed.");
    }
    if (intent.expectedNonce != null && tx.nonce !== BigInt(intent.expectedNonce)) {
      fail("The prepared transaction has an unexpected nonce. Nothing was signed.");
    }
    if (prepared.from && prepared.from.toLowerCase() !==
        addressToString(intent.fromAddress).toLowerCase()) {
      fail("The prepared transaction is not from this wallet. Nothing was signed.");
    }
    var recomputed = signableHash(tx, chainId);
    var claimedHash;
    try { claimedHash = hexToBytes(prepared.hash); } catch (e) { claimedHash = null; }
    if (!claimedHash || !equalBytes(recomputed, claimedHash)) {
      fail("The prepared transaction hash does not match its contents. Nothing was signed.");
    }
    return {
      tx: tx,
      hash: recomputed,
      fee: tx.fee,
      nonce: tx.nonce,
      amount: tx.transfer.amounts[0],
      toAddress: tx.transfer.addrsTo[0],
      fromAddress: addressFromPk(tx.publicKey),
      version: tx.version,
      chainId: claimedChainId,
      chainFingerprint: chainFingerprint(claimedChainId)
    };
  }

  var api = {
    SCHEME_ID: SCHEME_ID,
    PK_LEN: PK_LEN,
    SK_LEN: SK_LEN,
    MAINNET_CHAIN_ID: MAINNET_CHAIN_ID,
    BLANK_FEE_CAP_MAX: BLANK_FEE_CAP_MAX,
    blankFeeCap: blankFeeCap,
    normalizeChainId: normalizeChainId,
    chainFingerprint: chainFingerprint,
    isValidTxHash: isValidTxHash,
    expectedTxHash: expectedTxHash,
    hexToBytes: hexToBytes,
    bytesToHex: bytesToHex,
    concat: concat,
    utf8: utf8,
    equalBytes: equalBytes,
    b64ToBytes: b64ToBytes,
    bytesToB64: bytesToB64,
    sha256: sha256,
    shake256: shake256,
    keccak512: keccak512,
    addressFromPk: addressFromPk,
    addressToString: addressToString,
    parseAddress: parseAddress,
    schemeFromPk: schemeFromPk,
    normalizeMnemonic: normalizeMnemonic,
    entropyToMnemonic: entropyToMnemonic,
    mnemonicToEntropy: mnemonicToEntropy,
    generateMnemonic: generateMnemonic,
    mnemonicToSeed: mnemonicToSeed,
    walletSeed: walletSeed,
    schemeSeed: schemeSeed,
    deriveSchemeSeed: deriveSchemeSeed,
    encryptSecret: encryptSecret,
    decryptSecret: decryptSecret,
    isLegacyPayload: isLegacyPayload,
    isUnsupportedPayload: isUnsupportedPayload,
    decodeTransferTx: decodeTransferTx,
    signableHash: signableHash,
    verifyPreparedTransfer: verifyPreparedTransfer
  };

  global.QSCCore = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
