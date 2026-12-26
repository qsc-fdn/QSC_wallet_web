/* QSC Wallet: keys live in this browser. The server only prepares and relays. */
(function () {
  "use strict";

  /* Directory of the wallet page: "/" at the host root, "/wallet/" under a path. */
  var BASE = (function () {
    var path = location.pathname || "/";
    return path.charAt(path.length - 1) === "/" ? path : path.replace(/[^/]*$/, "");
  })();
  var META_KEY = "qsc.wallet.meta.v1";
  var VAULT_KEY = "qsc.wallet.vault.v1";
  var SHOR = 1000000000n;
  var SCHEME_LABEL = {
    ml_dsa_44: "ML-DSA-44",
    ml_dsa_65: "ML-DSA-65",
    ml_dsa_87: "ML-DSA-87",
    slh_dsa_sha2_256s: "SLH-DSA-SHA2-256s"
  };
  /* Length of the secret key in hex digits, as the node writes it. */
  var SK_LEN = {
    ml_dsa_44: 5120,
    ml_dsa_65: 8064,
    ml_dsa_87: 9792,
    slh_dsa_sha2_256s: 256
  };

  var $ = function (id) { return document.getElementById(id); };
  var state = {
    cfg: null,
    vault: null,
    meta: { lockMinutes: 5 },
    session: null,
    pending: null,
    idleTimer: null,
    screen: "",
    overview: null
  };
  /* Backup check after create: the words and the three asked positions. */
  var VERIFY = { words: [], positions: [] };
  /* Restore screen: 24 word boxes, the active box, and the checksum result. */
  var RECOVER = { words: [], active: -1, built: false, ready: false, token: 0 };

  /* ---------------- language ---------------- */

  var LANG_KEY = "qsc.wallet.lang.v1";
  var DICT = (window.QSCI18N && window.QSCI18N.zh) || {};
  var lang = "en";
  var textNodes = [];

  function locale() { return lang === "zh" ? "zh-CN" : "en"; }

  function t(text) { return lang === "zh" ? (DICT[text] || text) : text; }

  function tf(text, vars) {
    var out = t(text);
    Object.keys(vars || {}).forEach(function (key) {
      out = out.split("{" + key + "}").join(String(vars[key]));
    });
    return out;
  }

  /* Translate a message from the relay; numbered words use a pattern. */
  function serverError(message) {
    var text = String(message || "");
    var word = /^Word (\d+) is not in the BIP39 word list\.$/.exec(text);
    if (word) return tf("Word {n} is not in the BIP39 word list.", { n: word[1] });
    if (/^invalid address:/i.test(text)) return t("Enter a valid QSC address.");
    if (/^wallet creation failed:/i.test(text)) return t("The node could not create the wallet. Try again.");
    if (/^wallet recovery failed:/i.test(text)) return t("The node could not restore the wallet. Check the words and settings.");
    if (/^cannot reach the node/i.test(text)) return t("Cannot reach the node. Check that the node is online.");
    if (/^the node did not answer in time/i.test(text)) return t("The node did not answer in time. Try again.");
    if (/^the node refused this request/i.test(text)) return t("The node refused this request.");
    if (/^unsupported signature scheme/i.test(text)) return t("This signature scheme is not supported.");
    if (/^request body is too large/i.test(text)) return t("The request is too large.");
    return t(text);
  }

  /* Turn any error into a message a user can understand. */
  function userError(error) {
    var raw = String((error && error.message) || error || "");
    if (/aes-gcm|invalid tag|passphrase required|empty payload|truncated payload|invalid base64|wrong passphrase|damaged key/i.test(raw)) {
      return t("Wrong passphrase or damaged key.");
    }
    if (/failed to fetch|fetch failed|networkerror|network request failed|load failed|offline/i.test(raw)) {
      return t("Cannot reach the relay. Check your connection and try again.");
    }
    if (/^request failed \(\d+\)$/i.test(raw)) {
      return t("The relay has a problem. Try again later.");
    }
    return serverError(raw);
  }

  function snapshotText() {
    var walker = document.createTreeWalker($("app"), NodeFilter.SHOW_TEXT, null);
    var node;
    textNodes = [];
    while ((node = walker.nextNode())) {
      var key = String(node.nodeValue || "").trim();
      if (key) textNodes.push({ node: node, raw: node.nodeValue, key: key });
    }
    Array.prototype.forEach.call(document.querySelectorAll("[placeholder]"), function (el) {
      if (!el.hasAttribute("data-ph")) el.setAttribute("data-ph", el.getAttribute("placeholder"));
    });
    Array.prototype.forEach.call(document.querySelectorAll("[title]"), function (el) {
      if (!el.hasAttribute("data-title")) el.setAttribute("data-title", el.getAttribute("title"));
    });
  }

  function applyLang() {
    document.documentElement.lang = locale();
    textNodes.forEach(function (item) {
      var english = item.raw;
      var chinese = item.raw.replace(item.key, DICT[item.key] || item.key);
      var current = item.node.nodeValue;
      // Skip text that the app wrote itself, such as a balance or an address.
      if (current !== english && current !== chinese) return;
      item.node.nodeValue = t(item.key) === item.key ? english : chinese;
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-ph]"), function (el) {
      el.setAttribute("placeholder", t(el.getAttribute("data-ph")));
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-title]"), function (el) {
      var label = t(el.getAttribute("data-title"));
      el.setAttribute("title", label);
      if (el.hasAttribute("aria-label")) el.setAttribute("aria-label", label);
    });
    Array.prototype.forEach.call(document.querySelectorAll(".lang-btn"), function (btn) {
      btn.textContent = lang === "zh" ? "EN" : "中文";
    });
  }

  function setLang(next) {
    lang = next === "zh" ? "zh" : "en";
    try { localStorage.setItem(LANG_KEY, lang); } catch (e) { /* private mode */ }
    applyLang();
    if (state.screen) show(state.screen);
  }

  /* ---------------- helpers ---------------- */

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

  function b64encode(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function formatQsc(shor, digits) {
    var neg = shor < 0n;
    var v = neg ? -shor : shor;
    var whole = v / SHOR;
    var frac = (v % SHOR).toString().padStart(9, "0").slice(0, digits == null ? 4 : digits);
    return (neg ? "-" : "") + whole.toString() + (frac ? "." + frac : "");
  }

  function parseQsc(text) {
    var s = String(text || "").trim().replace(/,/g, "");
    if (!/^\d*(\.\d*)?$/.test(s) || s === "" || s === ".") throw new Error(t("Enter a valid amount."));
    var parts = s.split(".");
    var frac = parts[1] || "";
    if (frac.length > 9) throw new Error(t("At most 9 decimals."));
    return BigInt(parts[0] || "0") * SHOR + BigInt((frac + "000000000").slice(0, 9));
  }

  function shortAddr(value) {
    var s = String(value || "");
    return s.length > 20 ? s.slice(0, 8) + "…" + s.slice(-6) : s;
  }

  function timeText(ts) {
    if (!ts) return "";
    try { return new Date(ts * 1000).toLocaleString(locale()); } catch (e) { return String(ts); }
  }

  function banner(el, text, ok) {
    if (!el) return;
    el.textContent = text || "";
    el.hidden = !text;
    el.classList.toggle("ok", !!ok);
  }

  function toast(text) {
    var el = $("toast");
    el.textContent = text;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { el.hidden = true; }, 2200);
  }

  function busy(button, on, label) {
    if (!button) return;
    if (on) {
      button.dataset.label = button.textContent;
      button.textContent = label || t("Working…");
      button.disabled = true;
    } else {
      button.textContent = button.dataset.label || button.textContent;
      button.disabled = false;
    }
  }

  async function api(path, body, method) {
    var options = { headers: { "X-QSC-Wallet": "1" }, cache: "no-store" };
    if (method === "GET" || !body) {
      options.method = "GET";
    } else {
      options.method = "POST";
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    var response = await fetch(BASE + String(path).replace(/^\/+/, ""), options);
    var data = null;
    try { data = await response.json(); } catch (e) { data = null; }
    if (!response.ok) {
      throw new Error((data && data.error) || ("request failed (" + response.status + ")"));
    }
    return data || {};
  }

  /* ---------------- vault (QSCW2, same format as the node) ---------------- */

  async function deriveKey(passphrase, salt) {
    var material = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: salt, iterations: 200000, hash: "SHA-256" },
      material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  async function encryptSecret(hexSecret, passphrase) {
    if (!window.crypto || !crypto.subtle) throw new Error(t("This page needs HTTPS for WebCrypto."));
    var magic = new TextEncoder().encode("QSCW2");
    var salt = crypto.getRandomValues(new Uint8Array(16));
    var nonce = crypto.getRandomValues(new Uint8Array(12));
    var key = await deriveKey(passphrase, salt);
    var body = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: magic },
      key, new TextEncoder().encode(hexSecret));
    var out = new Uint8Array(magic.length + salt.length + nonce.length + body.byteLength);
    out.set(magic, 0);
    out.set(salt, magic.length);
    out.set(nonce, magic.length + salt.length);
    out.set(new Uint8Array(body), magic.length + salt.length + nonce.length);
    return b64encode(out);
  }

  function decryptSecret(payload, passphrase) {
    if (!(window.QSCWalletCrypto && typeof window.QSCWalletCrypto.decrypt === "function")) {
      throw new Error(t("Unlock helper did not load. Reload the page."));
    }
    try {
      return window.QSCWalletCrypto.decrypt(payload, passphrase);
    } catch (error) {
      // The library says "aes-gcm: invalid tag" when the passphrase does not match.
      throw new Error(t("Wrong passphrase or damaged key."));
    }
  }

  function saveVault(vault) {
    localStorage.setItem(VAULT_KEY, JSON.stringify(vault));
    localStorage.setItem(META_KEY, JSON.stringify(state.meta));
    state.vault = vault;
  }

  function loadVault() {
    try {
      state.vault = JSON.parse(localStorage.getItem(VAULT_KEY) || "null");
      var meta = JSON.parse(localStorage.getItem(META_KEY) || "null");
      if (meta && typeof meta === "object") state.meta = Object.assign(state.meta, meta);
    } catch (e) {
      state.vault = null;
    }
    return state.vault;
  }

  function isLocked() { return !state.session; }

  /* ---------------- screens ---------------- */

  var TITLES = {
    welcome: ["QSC Wallet", "Start"],
    create: ["New wallet", "Create"],
    backup: ["Save your backup", "Create"],
    import: ["Import a wallet", "Restore"],
    recover: ["Restore from 24 words", "Restore"],
    unlock: ["Unlock", "Wallet"],
    home: ["Wallet", "Home"],
    send: ["Send QSC", "Transfer"],
    receive: ["Receive QSC", "Address"],
    history: ["Activity", "History"],
    settings: ["Settings", "Wallet"]
  };
  var TABS = ["home", "send", "receive", "settings"];

  function show(name) {
    var target = $("screen-" + name);
    if (!target) return;
    // Drop the recovery phrase from the page as soon as the backup screen closes.
    if (state.screen === "backup" && name !== "backup") {
      $("backup-phrase").textContent = "";
      VERIFY.words = [];
    }
    Array.prototype.forEach.call(document.querySelectorAll(".screen"), function (el) {
      el.hidden = el !== target;
    });
    state.screen = name;
    var title = TITLES[name] || ["Wallet", ""];
    $("screen-title").textContent = t(title[0]);
    $("screen-eyebrow").textContent = t(title[1]);
    $("topbar").hidden = name === "welcome";
    $("go-unlock").hidden = !state.vault;
    $("tabbar").hidden = TABS.indexOf(name) < 0;
    $("lock-btn").hidden = isLocked();
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (tab) {
      tab.classList.toggle("active", tab.dataset.tab === name);
    });
    if (name === "home") refreshHome();
    if (name === "receive") renderReceive();
    if (name === "history") refreshHistory();
    if (name === "settings") renderSettings();
    if (name === "send") prepareSendScreen();
    if (name === "recover") { buildRecoverGrid(); updateRecoverState(); }
    if (name === "backup" && !$("backup-check").hidden) labelVerifyInputs();
    window.scrollTo(0, 0);
  }

  function goto(name) {
    if (location.hash !== "#/" + name) {
      history.replaceState(null, "", "#/" + name);
    }
    show(name);
  }

  /* ---------------- session ---------------- */

  function openSession(hexSecret) {
    var vault = state.vault;
    var expected = SK_LEN[vault.scheme];
    var hex = String(hexSecret || "").replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]+$/.test(hex) || (expected && hex.length !== expected)) {
      throw new Error(t("Wrong passphrase or damaged key."));
    }
    state.session = {
      address: vault.address,
      pk: vault.pk,
      scheme: vault.scheme,
      sk: hex,
      since: Date.now()
    };
    resetIdle();
  }

  function lock() {
    state.session = null;
    state.pending = null;
    clearTimeout(state.idleTimer);
    if (state.vault) goto("unlock");
  }

  /* Sign out: drop the open key and return to the start page. The encrypted
     wallet stays on this device, so the same address can be unlocked again. */
  function signOut() {
    state.session = null;
    state.pending = null;
    clearTimeout(state.idleTimer);
    goto("welcome");
    toast(t("You are signed out. The wallet stays on this device."));
  }

  function confirmReplace() {
    if (!state.vault) return true;
    return window.confirm(t("This browser already holds a wallet. Replace it? Export a backup first if you need the old one."));
  }

  function resetIdle() {
    clearTimeout(state.idleTimer);
    var minutes = Number(state.meta.lockMinutes);
    if (!state.session || !minutes) return;
    state.idleTimer = setTimeout(lock, minutes * 60000);
  }

  ["pointerdown", "keydown", "visibilitychange"].forEach(function (name) {
    document.addEventListener(name, function () {
      if (state.session) resetIdle();
    }, true);
  });

  /* ---------------- create ---------------- */

  async function createWallet(event) {
    event.preventDefault();
    var button = $("create-submit");
    var pass = $("create-pass").value;
    var pass2 = $("create-pass2").value;
    banner($("create-error"), "");
    if (pass.length < 8) return banner($("create-error"), t("Use a passphrase of at least 8 characters."));
    if (pass !== pass2) return banner($("create-error"), t("The passphrases do not match."));
    if (!window.crypto || !crypto.subtle) {
      return banner($("create-error"), t("This page needs HTTPS. Open the https address."));
    }
    if (!confirmReplace()) return;
    busy(button, true, t("Creating…"));
    try {
      var scheme = $("create-scheme").value;
      var result = await api("/api/wallet/create", { scheme: scheme });
      if (!result || !result.hexseed || !result.pk || !result.mnemonic) {
        throw new Error(t("The node returned an empty wallet."));
      }
      var enc = await encryptSecret(result.hexseed, pass);
      var vault = {
        version: 1,
        address: result.address,
        pk: result.pk,
        scheme: scheme,
        enc: enc,
        index: result.index || 0,
        created: new Date().toISOString()
      };
      state.meta = { lockMinutes: 5 };
      saveVault(vault);
      renderPhrase($("backup-phrase"), result.mnemonic);
      VERIFY.words = String(result.mnemonic).trim().split(/\s+/);
      VERIFY.positions = [];
      $("backup-words").hidden = false;
      $("backup-check").hidden = true;
      banner($("verify-error"), "");
      $("backup-address").textContent = vault.address;
      $("backup-scheme").textContent = SCHEME_LABEL[scheme] || scheme;
      $("create-form").reset();
      state.session = {
        address: vault.address, pk: vault.pk, scheme: scheme,
        sk: result.hexseed, since: Date.now()
      };
      resetIdle();
      goto("backup");
    } catch (error) {
      banner($("create-error"), userError(error));
    } finally {
      busy(button, false);
    }
  }

  function renderPhrase(box, phrase) {
    if (!box) return;
    box.textContent = "";
    String(phrase || "").split(/\s+/).filter(Boolean).forEach(function (word, i) {
      var cell = document.createElement("div");
      cell.className = "word";
      var num = document.createElement("span");
      num.className = "num";
      num.textContent = String(i + 1);
      var text = document.createElement("span");
      text.textContent = word;
      cell.appendChild(num);
      cell.appendChild(text);
      box.appendChild(cell);
    });
  }

  /* ---------------- check the backup after create ---------------- */

  function labelVerifyInputs() {
    VERIFY.positions.forEach(function (pos, slot) {
      var label = $("verify-label-" + slot);
      if (label) label.textContent = tf("Word {n}", { n: pos + 1 });
    });
  }

  function startBackupCheck() {
    if (!VERIFY.words || VERIFY.words.length !== 24) return;
    var pool = [];
    for (var i = 0; i < 24; i++) pool.push(i);
    for (var j = pool.length - 1; j > 0; j--) {
      var r = Math.floor(Math.random() * (j + 1));
      var tmp = pool[j]; pool[j] = pool[r]; pool[r] = tmp;
    }
    VERIFY.positions = pool.slice(0, 3).sort(function (a, b) { return a - b; });
    labelVerifyInputs();
    ["verify-0", "verify-1", "verify-2"].forEach(function (id) { $(id).value = ""; });
    banner($("verify-error"), "");
    $("backup-words").hidden = true;
    $("backup-check").hidden = false;
    $("verify-0").focus();
  }

  function checkBackupWords() {
    banner($("verify-error"), "");
    var ok = VERIFY.words.length === 24;
    VERIFY.positions.forEach(function (pos, slot) {
      var answer = String($("verify-" + slot).value || "").trim().toLowerCase().replace(/\s+/g, " ");
      if (answer !== VERIFY.words[pos]) ok = false;
    });
    if (!ok) {
      banner($("verify-error"), t("The words do not match. Check your paper and try again."));
      return;
    }
    VERIFY.words = [];
    VERIFY.positions = [];
    ["verify-0", "verify-1", "verify-2"].forEach(function (id) { $(id).value = ""; });
    $("backup-check").hidden = true;
    $("backup-words").hidden = false;
    goto("home");
  }

  /* ---------------- recover from 24 words ---------------- */

  function wordLib() { return window.QSC_BIP39 || null; }

  function recoverInput(position) {
    return document.getElementById("recover-word-" + position);
  }

  function focusRecoverBox(position) {
    var input = recoverInput(position);
    if (!input) return;
    input.focus();
    try { input.setSelectionRange(input.value.length, input.value.length); } catch (e) { /* ignore */ }
    RECOVER.active = position;
  }

  function buildRecoverGrid() {
    if (RECOVER.built) return;
    var grid = $("recover-grid");
    if (!grid) return;
    RECOVER.built = true;
    RECOVER.words = new Array(24).fill("");
    for (var i = 0; i < 24; i++) {
      (function (position) {
        var box = document.createElement("div");
        box.className = "word-box";
        box.addEventListener("click", function () { focusRecoverBox(position); });
        var num = document.createElement("span");
        num.className = "num";
        num.textContent = String(position + 1);
        var input = document.createElement("input");
        input.id = "recover-word-" + position;
        input.type = "text";
        input.autocomplete = "off";
        input.spellcheck = false;
        input.setAttribute("autocapitalize", "off");
        input.setAttribute("autocorrect", "off");
        input.addEventListener("focus", function () {
          RECOVER.active = position;
          updateRecoverState();
        });
        input.addEventListener("input", function () { onRecoverInput(position, input.value); });
        input.addEventListener("keydown", function (event) {
          if (event.key === "Enter") {
            event.preventDefault();
            commitRecoverWord(position);
          } else if (event.key === "Backspace" && !input.value && position > 0) {
            focusRecoverBox(position - 1);
            updateRecoverState();
          }
        });
        box.appendChild(num);
        box.appendChild(input);
        grid.appendChild(box);
      })(i);
    }
  }

  function advanceRecover(from) {
    var next = -1;
    for (var i = from + 1; i < 24; i++) {
      if (!RECOVER.words[i]) { next = i; break; }
    }
    if (next < 0) {
      for (var j = from + 1; j < 24; j++) { next = j; break; }
    }
    if (next >= 0) focusRecoverBox(next);
  }

  function onRecoverInput(position, raw) {
    var text = String(raw || "");
    if (/\s/.test(text)) {
      var parts = text.toLowerCase().split(/\s+/).filter(Boolean);
      if (parts.length > 1) {
        var slot = position;
        for (var i = 0; i < parts.length && slot < 24; i++, slot++) {
          RECOVER.words[slot] = parts[i].replace(/[^a-z]/g, "");
          var target = recoverInput(slot);
          if (target) target.value = RECOVER.words[slot];
        }
        RECOVER.active = Math.min(slot, 23);
        advanceRecover(RECOVER.active - 1);
        updateRecoverState();
        return;
      }
    }
    var lib = wordLib();
    var word = text.toLowerCase().replace(/[^a-z]/g, "").slice(0, 16);
    var input = recoverInput(position);
    RECOVER.words[position] = word;
    if (input && input.value !== word) input.value = word;
    RECOVER.active = position;
    var matches = lib && word ? lib.candidates(word) : [];
    if (word && matches.length === 1) {
      RECOVER.words[position] = matches[0];
      if (input) input.value = matches[0];
      advanceRecover(position);
    }
    updateRecoverState();
  }

  function commitRecoverWord(position) {
    var lib = wordLib();
    var word = RECOVER.words[position];
    if (!lib || !word) return;
    if (lib.isWord(word)) {
      advanceRecover(position);
    } else {
      var matches = lib.candidates(word);
      if (matches.length === 1) {
        RECOVER.words[position] = matches[0];
        var input = recoverInput(position);
        if (input) input.value = matches[0];
        advanceRecover(position);
      }
    }
    updateRecoverState();
  }

  function renderRecoverSuggestions() {
    var box = $("recover-suggest");
    if (!box) return;
    box.textContent = "";
    var lib = wordLib();
    var pos = RECOVER.active;
    var word = pos >= 0 && pos < 24 ? RECOVER.words[pos] : "";
    var list = lib && word ? lib.candidates(word) : [];
    if (!list.length) { box.hidden = true; return; }
    box.hidden = false;
    list.forEach(function (candidate) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "chip";
      button.textContent = candidate;
      button.addEventListener("click", function () {
        var at = RECOVER.active;
        if (at < 0 || at >= 24) return;
        RECOVER.words[at] = candidate;
        var input = recoverInput(at);
        if (input) input.value = candidate;
        advanceRecover(at);
        updateRecoverState();
      });
      box.appendChild(button);
    });
  }

  function setRecoverStatus(text, state) {
    var box = $("recover-count");
    if (!box) return;
    box.textContent = text;
    box.setAttribute("data-state", state || "");
  }

  function updateRecoverState() {
    var grid = $("recover-grid");
    if (!grid || !RECOVER.built) return;
    var lib = wordLib();
    var filled = 0;
    var firstInvalid = -1;
    for (var i = 0; i < 24; i++) {
      var word = RECOVER.words[i] || "";
      if (word) filled++;
      if (firstInvalid < 0 && word && (!lib || !lib.isWord(word))) firstInvalid = i;
    }
    Array.prototype.forEach.call(grid.querySelectorAll(".word-box"), function (box, index) {
      var word = RECOVER.words[index] || "";
      box.classList.toggle("active", RECOVER.active === index);
      box.classList.toggle("valid", !!lib && !!word && lib.isWord(word));
      box.classList.toggle("invalid", !!word && (!lib || !lib.isWord(word)));
    });
    renderRecoverSuggestions();
    var button = $("recover-submit");
    var allValid = filled === 24 && firstInvalid < 0;
    var token = ++RECOVER.token;
    RECOVER.ready = false;
    if (button && !allValid) button.disabled = true;
    if (!lib) {
      setRecoverStatus(t("Word list did not load. Reload the page."), "error");
    } else if (firstInvalid >= 0) {
      setRecoverStatus(tf("Word {n} is not in the BIP39 word list.", { n: firstInvalid + 1 }), "error");
    } else if (filled < 24) {
      setRecoverStatus(tf("{count} of 24 words", { count: filled }), "muted");
    } else {
      if (button) button.disabled = true;
      setRecoverStatus(t("Checking…"), "muted");
      lib.checksumOk(RECOVER.words).then(function (ok) {
        if (token !== RECOVER.token) return;
        RECOVER.ready = ok;
        if (ok) setRecoverStatus(t("Phrase is valid."), "success");
        else setRecoverStatus(t("The recovery phrase checksum is not valid."), "error");
        if (button) button.disabled = !ok;
      });
    }
  }

  async function recoverWallet() {
    var button = $("recover-submit");
    banner($("recover-error"), "");
    try {
      var lib = wordLib();
      if (!lib) throw new Error(t("Word list did not load. Reload the page."));
      var filled = RECOVER.words.filter(Boolean).length;
      var badIndex = RECOVER.words.findIndex(function (word) { return word && !lib.isWord(word); });
      if (badIndex >= 0) throw new Error(tf("Word {n} is not in the BIP39 word list.", { n: badIndex + 1 }));
      if (filled !== 24) throw new Error(t("A recovery phrase must have 24 words."));
      if (!RECOVER.ready) throw new Error(t("The recovery phrase checksum is not valid."));
      var phrase = RECOVER.words.join(" ");
      var scheme = $("recover-scheme").value;
      var indexText = String($("recover-index").value || "").trim() || "0";
      var newPass = $("recover-pass-new").value;
      if (!/^\d+$/.test(indexText) || Number(indexText) > 4294967295) {
        throw new Error(t("Key index must be between 0 and 4294967295."));
      }
      if (newPass.length < 8) throw new Error(t("Set a new passphrase of at least 8 characters for this device."));
      if (!window.crypto || !crypto.subtle) {
        throw new Error(t("This page needs HTTPS. Open the https address."));
      }
      if (!confirmReplace()) return;
      busy(button, true, t("Restoring…"));
      var result = await api("/api/wallet/recover", {
        mnemonic: phrase,
        scheme: scheme,
        index: Number(indexText),
        passphrase: $("recover-passphrase").value
      });
      if (!result || !result.hexseed || !result.pk || !result.address) {
        throw new Error(t("The node returned an empty wallet."));
      }
      var enc = await encryptSecret(result.hexseed, newPass);
      var vault = {
        version: 1,
        address: result.address,
        pk: result.pk,
        scheme: scheme,
        enc: enc,
        index: Number(indexText),
        created: new Date().toISOString()
      };
      state.meta = { lockMinutes: 5 };
      saveVault(vault);
      state.session = {
        address: vault.address, pk: vault.pk, scheme: scheme,
        sk: result.hexseed, since: Date.now()
      };
      resetIdle();
      RECOVER.words = new Array(24).fill("");
      RECOVER.active = -1;
      for (var r = 0; r < 24; r++) {
        var box = recoverInput(r);
        if (box) box.value = "";
      }
      $("recover-index").value = "0";
      $("recover-passphrase").value = "";
      $("recover-pass-new").value = "";
      updateRecoverState();
      toast(t("Wallet restored."));
      goto("home");
    } catch (error) {
      banner($("recover-error"), userError(error));
    } finally {
      busy(button, false);
    }
  }

  function walletFile(vault) {
    return JSON.stringify({
      version: 1,
      encrypted: true,
      addresses: [{
        address: vault.address,
        pk: vault.pk,
        hexseed: vault.enc,
        hashFunction: vault.scheme,
        scheme: vault.scheme
      }]
    }, null, 2);
  }

  function downloadWallet() {
    if (!state.vault) return;
    var blob = new Blob([walletFile(state.vault)], { type: "application/json" });
    var stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*/, "").replace("T", "-");
    var link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "qsc-wallet-" + stamp + ".json";
    document.body.appendChild(link);
    link.click();
    setTimeout(function () { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
    toast(t("Backup saved. Keep the passphrase with it."));
  }

  /* ---------------- import ---------------- */

  function showImportFile() {
    var nameEl = $("import-file-name");
    if (!nameEl) return;
    var input = $("import-file");
    var file = input && input.files && input.files[0];
    var text = file ? file.name : t("Choose a wallet.json file");
    // Keep the same text node so the language switch can still find it.
    if (nameEl.firstChild && nameEl.firstChild.nodeType === 3) nameEl.firstChild.nodeValue = text;
    else nameEl.textContent = text;
    var drop = nameEl.parentNode;
    if (drop && drop.classList) drop.classList.toggle("has-file", !!file);
  }

  function schemeFromItem(item) {
    var pk = String(item.pk || "").replace(/^0x/i, "");
    var byLength = { 64: "slh_dsa_sha2_256s", 1312: "ml_dsa_44", 1952: "ml_dsa_65", 2592: "ml_dsa_87" };
    if (byLength[pk.length / 2]) return byLength[pk.length / 2];
    var name = item.scheme || item.hashFunction || item.hash_function || "";
    if (SCHEME_LABEL[name]) return name;
    return "";
  }

  async function importWallet(event) {
    if (event) event.preventDefault();
    var button = $("import-submit");
    banner($("import-error"), "");
    busy(button, true, t("Importing…"));
    try {
      var item = null;
      var fileInput = $("import-file");
      var file = fileInput.files && fileInput.files[0];
      var passphrase = $("import-pass").value;
      var newPass = $("import-pass-new").value;
      if (newPass.length < 8) throw new Error(t("Set a new passphrase of at least 8 characters for this device."));
      if (!confirmReplace()) return;

      if (file) {
        var data;
        try { data = JSON.parse(await file.text()); } catch (parseError) {
          throw new Error(t("This file is not a wallet file."));
        }
        var items = Array.isArray(data) ? data : (data.addresses || [data]);
        if (!items.length) throw new Error(t("No address in this file."));
        item = items[0];
      } else {
        var raw = $("import-key").value.trim().replace(/^0x/i, "").replace(/\s+/g, "");
        if (!raw) throw new Error(t("Choose a wallet file or paste a secret key."));
        var bytes = raw.length / 2;
        var scheme = null;
        if (bytes === 2560) scheme = "ml_dsa_44";
        else if (bytes === 4032) scheme = "ml_dsa_65";
        else if (bytes === 4896) scheme = "ml_dsa_87";
        else if (bytes === 128) scheme = "slh_dsa_sha2_256s";
        if (!scheme) throw new Error(tf("Unrecognised secret key length ({n} bytes).", { n: bytes }));
        var pk = scheme === "slh_dsa_sha2_256s"
          ? raw.slice(0, 128)
          : window.QSCPQ.publicKey(scheme, raw);
        item = { pk: pk, hexseed: raw, scheme: scheme };
      }

      var secret = item.hexseed;
      if (!secret) throw new Error(t("This entry has no secret key."));
      var looksHex = /^[0-9a-fA-F]+$/.test(secret);
      if (!looksHex) {
        if (!passphrase) throw new Error(t("This file is encrypted. Enter its passphrase."));
        secret = decryptSecret(secret, passphrase);
      }
      secret = String(secret).replace(/^0x/i, "");
      var itemScheme = schemeFromItem(item);
      if (itemScheme && SK_LEN[itemScheme] && secret.length !== SK_LEN[itemScheme]) {
        throw new Error(t("Wrong passphrase or damaged key."));
      }
      if (!itemScheme) throw new Error(t("Cannot read the signature scheme of this wallet."));

      var derived = await api("/api/wallet/address-from-pk", { pk: item.pk });
      if (!derived.address) throw new Error(t("The node could not derive the address."));
      if (item.address && String(item.address).toLowerCase() !== String(derived.address).toLowerCase()) {
        toast(t("Address did not match the key; the derived one is used."));
      }
      var enc2 = await encryptSecret(secret, newPass);
      var vault = {
        version: 1,
        address: derived.address,
        pk: item.pk,
        scheme: itemScheme,
        enc: enc2,
        created: new Date().toISOString()
      };
      state.meta = { lockMinutes: 5 };
      saveVault(vault);
      state.session = {
        address: vault.address, pk: vault.pk, scheme: itemScheme,
        sk: secret, since: Date.now()
      };
      resetIdle();
      $("import-form") && $("import-form").reset();
      $("import-file").value = "";
      showImportFile();
      $("import-key").value = "";
      $("import-pass").value = "";
      $("import-pass-new").value = "";
      toast(t("Wallet imported."));
      goto("home");
    } catch (error) {
      banner($("import-error"), userError(error));
    } finally {
      busy(button, false);
    }
  }

  /* ---------------- unlock ---------------- */

  function unlockWallet(event) {
    event.preventDefault();
    var button = $("unlock-submit");
    banner($("unlock-error"), "");
    var passphrase = $("unlock-pass").value;
    if (!passphrase) {
      banner($("unlock-error"), t("Enter the passphrase."));
      return;
    }
    busy(button, true, t("Opening…"));
    setTimeout(function () {
      try {
        var vault = state.vault;
        openSession(decryptSecret(vault.enc, passphrase));
        $("unlock-pass").value = "";
        goto("home");
      } catch (error) {
        banner($("unlock-error"), userError(error));
      } finally {
        busy(button, false);
      }
    }, 20);
  }

  /* ---------------- home ---------------- */

  async function refreshHome() {
    if (!state.session) return;
    var address = state.session.address;
    $("home-address").textContent = address;
    $("net-text").textContent = t("checking");
    try {
      var data = await api("/api/overview?address=" + encodeURIComponent(address), null, "GET");
      state.overview = data;
      var account = data.account || {};
      $("home-balance").textContent = formatQsc(BigInt(account.balance || 0)) + " QSC";
      $("home-fiat").textContent = SCHEME_LABEL[state.session.scheme] || state.session.scheme;
      $("home-staked").textContent = formatQsc(BigInt(account.staked || 0));
      $("home-nonce").textContent = String(account.nonce || 0);
      var node = data.node || {};
      $("home-height").textContent = String(node.height || "—");
      $("home-final").textContent = String(node.finalized_height || "—");
      $("net-text").textContent = node.synced ? t("synced") : t("node");
      $("net-dot").classList.toggle("bad", !node.synced);
      $("send-balance").textContent = formatQsc(BigInt(account.balance || 0)) + " QSC";
      banner($("home-warning"), data.warning || "");
      renderRows($("home-history"), (data.history || []).slice(0, 5));
    } catch (error) {
      $("net-text").textContent = t("offline");
      $("net-dot").classList.add("bad");
      banner($("home-warning"), tf("Cannot reach the node: {msg}", { msg: userError(error) }));
    }
  }

  function renderRows(box, rows) {
    if (!box) return;
    box.textContent = "";
    if (!rows.length) {
      var empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = t("No transactions yet.");
      box.appendChild(empty);
      return;
    }
    rows.forEach(function (row) {
      var line = document.createElement("div");
      line.className = "row";
      var left = document.createElement("div");
      left.className = "left";
      var tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = (row.direction === "in" ? t("Received") : t("Sent")) + " · " + timeText(row.timestamp);
      var sub = document.createElement("span");
      sub.className = "sub";
      sub.textContent = row.direction === "in"
        ? tf("from {addr}", { addr: shortAddr(row.counterparty || "") })
        : tf("to {addr}", { addr: shortAddr(row.counterparty || "") });
      left.appendChild(tag);
      left.appendChild(sub);
      var amount = document.createElement("span");
      amount.className = "amount " + (row.direction === "in" ? "in" : "out");
      amount.textContent = (row.amount > 0 ? "+" : "") + formatQsc(BigInt(row.amount || 0)) + " QSC";
      line.appendChild(left);
      line.appendChild(amount);
      box.appendChild(line);
    });
  }

  async function refreshHistory() {
    if (!state.session) return;
    var box = $("history-list");
    box.textContent = t("Loading…");
    try {
      var data = await api("/api/overview?address=" + encodeURIComponent(state.session.address), null, "GET");
      state.overview = data;
      renderRows(box, data.history || []);
    } catch (error) {
      box.textContent = tf("Cannot load history: {msg}", { msg: userError(error) });
    }
  }

  /* ---------------- send ---------------- */

  function prepareSendScreen() {
    banner($("send-error"), "");
    banner($("send-result"), "");
    $("send-confirm").hidden = true;
    $("send-form").hidden = false;
    if (state.session) $("send-balance").textContent =
      $("home-balance").textContent.replace(" QSC", "");
  }

  async function reviewSend(event) {
    event.preventDefault();
    var button = $("send-review");
    banner($("send-error"), "");
    if (!state.session) return banner($("send-error"), t("Unlock the wallet first."));
    busy(button, true, t("Checking…"));
    try {
      var to = $("send-to").value.trim();
      var amount = parseQsc($("send-amount").value);
      var feeText = $("send-fee").value.trim();
      var fee = feeText ? parseQsc(feeText) : 0n;
      if (amount <= 0n) throw new Error(t("Enter an amount above 0."));
      if (fee < 0n) throw new Error(t("The fee cannot be negative."));
      var prepared = await api("/api/transfer/prepare", {
        pk: state.session.pk,
        from: state.session.address,
        to: to,
        amount: Number(amount),
        fee: Number(fee)
      });
      var total = amount + BigInt(prepared.fee || 0);
      if (prepared.balance != null && total > BigInt(prepared.balance)) {
        throw new Error(tf("Not enough balance. Total is {total} QSC.", { total: formatQsc(total) }));
      }
      state.pending = { prepared: prepared, to: to, amount: amount };
      $("confirm-from").textContent = state.session.address;
      $("confirm-to").textContent = to;
      $("confirm-amount").textContent = formatQsc(amount, 9) + " QSC";
      $("confirm-fee").textContent = formatQsc(BigInt(prepared.fee || 0), 9) + " QSC";
      $("confirm-total").textContent = formatQsc(total, 9) + " QSC";
      $("confirm-nonce").textContent = String(prepared.nonce);
      $("send-form").hidden = true;
      $("send-confirm").hidden = false;
    } catch (error) {
      banner($("send-error"), userError(error));
    } finally {
      busy(button, false);
    }
  }

  async function signAndSend() {
    var button = $("send-sign");
    banner($("send-result"), "");
    if (!state.session || !state.pending) return;
    busy(button, true, t("Signing…"));
    try {
      var prepared = state.pending.prepared;
      var scheme = state.session.scheme;
      var signature;
      if (scheme === "slh_dsa_sha2_256s") {
        if (!window.sphincs || typeof window.sphincs.signDetached !== "function") {
          throw new Error(t("The SLH-DSA signer did not load. Reload the page."));
        }
        var full = await window.sphincs.signDetached(
          hexToBytes(prepared.hash), hexToBytes(state.session.sk));
        if (full.length === 29794) full = full.subarray(2);
        signature = bytesToHex(full);
      } else {
        if (!window.QSCPQ) throw new Error(t("The signer did not load. Reload the page."));
        signature = window.QSCPQ.sign(scheme, prepared.hash, state.session.sk);
      }
      var result = await api("/api/transfer/submit", {
        tx: prepared.tx,
        signature: signature
      });
      if (result.submitted) {
        banner($("send-result"), tf("Sent. Transaction {hash}", { hash: result.txhash }), true);
        $("send-form").reset();
        state.pending = null;
        setTimeout(function () { goto("home"); }, 1600);
      } else {
        banner($("send-result"), tf("The node rejected it: {msg}", { msg: result.description || result.code }));
      }
    } catch (error) {
      banner($("send-result"), userError(error));
    } finally {
      busy(button, false);
    }
  }

  /* ---------------- receive ---------------- */

  function renderReceive() {
    if (!state.session) return;
    var address = state.session.address;
    $("receive-address").textContent = address;
    var box = $("qr-box");
    box.textContent = "";
    try {
      var qr = qrcode(0, "M");
      qr.addData(address);
      qr.make();
      box.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
    } catch (error) {
      box.textContent = t("Cannot show the QR code.");
    }
  }

  /* ---------------- settings ---------------- */

  function renderSettings() {
    var vault = state.vault;
    if (!vault) return;
    $("settings-address").textContent = vault.address;
    $("settings-scheme").textContent = SCHEME_LABEL[vault.scheme] || vault.scheme;
    $("settings-created").textContent = vault.created
      ? new Date(vault.created).toLocaleString(locale()) : "—";
    $("settings-lock").value = String(state.meta.lockMinutes);
    $("about-version").textContent = (state.cfg && state.cfg.version) || "—";
    $("about-endpoint").textContent = (state.cfg && state.cfg.endpoint) || "—";
    banner($("settings-secret"), "");
  }

  function revealSecret() {
    banner($("settings-secret"), "");
    var pass = window.prompt(t("Enter the passphrase to show the secret key."));
    if (!pass) return;
    try {
      var secret = decryptSecret(state.vault.enc, pass);
      banner($("settings-secret"), tf("Secret key: {key}", { key: secret }));
    } catch (error) {
      banner($("settings-secret"), userError(error));
    }
  }

  function deleteWallet() {
    if (!window.confirm(t("Delete this wallet from this browser? You need the backup file and passphrase to get it back."))) {
      return;
    }
    localStorage.removeItem(VAULT_KEY);
    localStorage.removeItem(META_KEY);
    state.vault = null;
    state.session = null;
    goto("welcome");
  }

  /* ---------------- boot ---------------- */

  async function boot() {
    Array.prototype.forEach.call(document.querySelectorAll("[data-back]"), function (button) {
      button.addEventListener("click", function () {
        goto(state.vault && !state.session ? "unlock" : (state.vault ? "home" : "welcome"));
      });
    });

    $("go-create").addEventListener("click", function () { goto("create"); });
    $("go-recover").addEventListener("click", function () { goto("recover"); });
    buildRecoverGrid();
    $("go-import").addEventListener("click", function () { goto("import"); });
    $("create-form").addEventListener("submit", createWallet);
    $("recover-submit").addEventListener("click", recoverWallet);
    $("verify-submit").addEventListener("click", checkBackupWords);
    $("verify-back").addEventListener("click", function () {
      banner($("verify-error"), "");
      ["verify-0", "verify-1", "verify-2"].forEach(function (id) { $(id).value = ""; });
      $("backup-check").hidden = true;
      $("backup-words").hidden = false;
    });
    ["verify-0", "verify-1", "verify-2"].forEach(function (id) {
      $(id).addEventListener("keydown", function (event) {
        if (event.key === "Enter") { event.preventDefault(); checkBackupWords(); }
      });
    });
    $("import-submit").addEventListener("click", importWallet);
    $("import-file").addEventListener("change", showImportFile);
    $("unlock-form").addEventListener("submit", unlockWallet);
    $("unlock-reset").addEventListener("click", deleteWallet);
    $("unlock-switch").addEventListener("click", signOut);
    $("lock-btn").addEventListener("click", lock);
    $("backup-download").addEventListener("click", downloadWallet);
    $("backup-done").addEventListener("click", startBackupCheck);
    $("home-send").addEventListener("click", function () { goto("send"); });
    $("home-receive").addEventListener("click", function () { goto("receive"); });
    $("home-refresh").addEventListener("click", refreshHome);
    $("history-refresh").addEventListener("click", refreshHistory);
    $("copy-address").addEventListener("click", copyAddress);
    $("receive-copy").addEventListener("click", copyAddress);
    $("send-form").addEventListener("submit", reviewSend);
    $("send-sign").addEventListener("click", signAndSend);
    $("send-cancel").addEventListener("click", prepareSendScreen);
    $("settings-backup").addEventListener("click", downloadWallet);
    $("settings-reveal").addEventListener("click", revealSecret);
    $("settings-lock-now").addEventListener("click", lock);
    $("settings-signout").addEventListener("click", signOut);
    $("go-unlock").addEventListener("click", function () {
      if (!state.vault) return goto("welcome");
      $("unlock-address").textContent = shortAddr(state.vault.address);
      goto("unlock");
    });
    Array.prototype.forEach.call(document.querySelectorAll(".lang-btn"), function (button) {
      button.addEventListener("click", function () { setLang(lang === "zh" ? "en" : "zh"); });
    });
    $("settings-delete").addEventListener("click", deleteWallet);
    $("settings-lock").addEventListener("change", function () {
      state.meta.lockMinutes = Number(this.value);
      localStorage.setItem(META_KEY, JSON.stringify(state.meta));
      resetIdle();
      toast("Auto-lock updated.");
    });
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (tab) {
      tab.addEventListener("click", function () { goto(tab.dataset.tab); });
    });

    try {
      state.cfg = await api("/api/config", null, "GET");
      var allowed = state.cfg.schemes || [];
      ["create-scheme", "recover-scheme"].forEach(function (id) {
        var select = $(id);
        Array.prototype.forEach.call(select.options, function (option) {
          option.disabled = allowed.length > 0 && allowed.indexOf(option.value) < 0;
        });
        select.value = allowed.indexOf("ml_dsa_44") >= 0 ? "ml_dsa_44" : (allowed[0] || "ml_dsa_44");
      });
    } catch (error) {
      banner($("create-error"), tf("The relay is not answering: {msg}", { msg: userError(error) }));
    }

    var savedLang = "";
    try { savedLang = localStorage.getItem(LANG_KEY) || ""; } catch (e) { savedLang = ""; }
    lang = savedLang === "zh" || savedLang === "en" ? savedLang
      : (/^zh/i.test(navigator.language || "") ? "zh" : "en");
    snapshotText();
    applyLang();

    if (window.crypto && crypto.subtle === undefined) {
      toast(t("This page has no WebCrypto. Open the https address."));
    }

    var vault = loadVault();
    if (!vault) {
      goto("welcome");
    } else {
      $("unlock-address").textContent = shortAddr(vault.address);
      goto("unlock");
    }

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register(BASE + "sw.js", { scope: BASE }).catch(function () {});
    }
  }

  function copyAddress() {
    var value = state.session ? state.session.address : "";
    if (!value) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(function () { toast(t("Address copied.")); },
        function () { toast(t("Copy failed. Select the address.")); });
    } else {
      toast(t("Copy is not available in this browser."));
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
