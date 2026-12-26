/* Local build-time chain config. Empty = pinned QSC mainnet chain_id in
 * qsc_core.js. A devnet/testnet build sets this to that network's chain_id
 * hex here, in the shipped files (the same value the relay is pinned to
 * with --chain-id-hex) — never from relay responses. This must stay an
 * external file: the page CSP (script-src 'self') blocks inline scripts,
 * so an inline assignment in index.html would never execute and the wallet
 * would silently fall back to the mainnet pin. */
window.QSC_WALLET_CHAIN_ID = "";
