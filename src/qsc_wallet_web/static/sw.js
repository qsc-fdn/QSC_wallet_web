/* QSC Wallet service worker: offline shell, never caches API replies.
   Files are network-first so an update shows up at once; the cache is only
   the fallback when the network is down. The shell lives under the directory
   of this script, so the wallet works at / and at /wallet/. */
var BASE = new URL("./", self.location.href).pathname;
var CACHE = "qsc-wallet-v14";
var SHELL = [
  BASE,
  BASE + "assets/styles.css",
  BASE + "assets/app.js",
  BASE + "assets/chain_config.js",
  BASE + "assets/qsc_pq.js",
  BASE + "assets/sphincs.js",
  BASE + "assets/qsc_core.js",
  BASE + "assets/qrcode.js",
  BASE + "assets/bip39.js",
  BASE + "assets/i18n.js",
  BASE + "assets/icons/logo.svg",
  BASE + "assets/icons/favicon.svg",
  BASE + "assets/icons/icon-192.png",
  BASE + "assets/icons/icon-512.png",
  BASE + "assets/icons/icon-maskable-512.png",
  BASE + "manifest.webmanifest"
];

self.addEventListener("install", function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) {
    return cache.addAll(SHELL);
  }).then(function () { return self.skipWaiting(); }));
});

self.addEventListener("activate", function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (key) {
      return key.indexOf("qsc-wallet-") === 0 && key !== CACHE;
    }).map(function (key) { return caches.delete(key); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener("fetch", function (event) {
  var request = event.request;
  if (request.method !== "GET") return;
  var url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.indexOf(BASE + "api/") === 0) return;

  if (request.mode === "navigate") {
    event.respondWith(fetch(request).then(function (response) {
      /* Only a good page may become the offline shell. */
      if (response.ok) {
        var copy = response.clone();
        caches.open(CACHE).then(function (cache) { cache.put(BASE, copy); });
      }
      return response;
    }).catch(function () {
      return caches.match(BASE);
    }));
    return;
  }

  event.respondWith(fetch(request).then(function (response) {
    if (response.ok) {
      var copy = response.clone();
      caches.open(CACHE).then(function (cache) { cache.put(request, copy); });
    }
    return response;
  }).catch(function () {
    return caches.match(request);
  }));
});
