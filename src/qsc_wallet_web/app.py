# coding=utf-8
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.
"""Mobile-first QSC web wallet relay.

The browser holds the keys and signs every transfer. This server does only
what a browser cannot do safely or at all:

* prepares the unsigned transaction through the node's public gRPC API,
* derives Q addresses from public keys (Keccak/SHAKE are not in WebCrypto),
* reads balances, node state and transaction history,
* pushes the signed transaction the browser returns.

Wallet creation and 24-word recovery happen entirely in the browser
(static/assets/qsc_core.js, derivation rule V1). There is deliberately no
endpoint that accepts or returns a mnemonic, passphrase, seed, or secret key.

Run:

    qsc-wallet-web --rpc-host 127.0.0.1 --rpc-port 19009

The node must accept gRPC on that address. The browser never talks to the node
directly; it only talks to this app.
"""
import argparse
import base64
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

import grpc
from flask import Flask, jsonify, request, send_from_directory
from waitress import serve

from qsc.core import chainid
from qsc.core.txs.Transaction import (Transaction,
                                      scheme_tag_activation_height,
                                      tx_version_at)
from qsc.crypto.address import (address_from_pk as stateless_address_from_pk,
                                address_from_string, address_to_string)
from qsc.crypto.slhdsa import SCHEMES as SLHDSA_SCHEMES, \
    scheme_from_public_key, scheme_id
from qsc.generated import qsc_pb2, qsc_pb2_grpc

APP_VERSION = "0.1.0"
DEFAULT_RPC_HOST = "127.0.0.1"
DEFAULT_RPC_PORT = 19009
RPC_TIMEOUT = int(os.environ.get("QSC_RPC_TIMEOUT", "15"))
RPC_RETRIES = max(1, int(os.environ.get("QSC_RPC_RETRIES", "2")))
MAX_PAGE_ITEMS = 50
MAX_AMOUNT = 1 << 62

# RESOURCE_EXHAUSTED is the node asking for less load; retrying it (the old
# behaviour) amplifies exactly the overload it reports.
TRANSIENT_RPC = {grpc.StatusCode.DEADLINE_EXCEEDED,
                 grpc.StatusCode.UNAVAILABLE}

# Per-client request budgets (requests per minute). The relay is
# unauthenticated by design, so this is the only brake on using it as a
# free amplified proxy into the node API.
RATE_LIMITS = {
    "/api/config": 120,
    "/api/overview": 60,
    "/api/transfer/prepare": 20,
    "/api/transfer/submit": 20,
}

CREATE_SCHEMES = tuple(s for s in ("ml_dsa_44", "ml_dsa_65", "ml_dsa_87",
                                   "slh_dsa_sha2_256s")
                       if s in SLHDSA_SCHEMES)

STATIC_FILES = ("index.html", "manifest.webmanifest", "sw.js")
ASSET_CACHE = ("styles.css", "app.js", "i18n.js", "bip39.js", "qsc_core.js",
               "qsc_pq.js", "sphincs.js", "qrcode.js")


def rpc_call(fn, *args, **kwargs):
    """Run one node call, retrying only transient failures.

    Pass retries=1 for calls that must not be repeated (PushTransaction).
    """
    kwargs.setdefault("timeout", RPC_TIMEOUT)
    retries = kwargs.pop("retries", RPC_RETRIES)
    last = None
    for attempt in range(max(1, retries)):
        try:
            return fn(*args, **kwargs)
        except grpc.RpcError as exc:
            last = exc
            if exc.code() not in TRANSIENT_RPC:
                raise
            if attempt + 1 < retries:
                time.sleep(0.5 * (attempt + 1))
    raise last


def _parse_amount(value, field):
    """Amounts travel as decimal strings so >2^53 shor stays exact.

    Plain ints are accepted for compatibility; bools, floats, and
    non-digit strings are not.
    """
    if isinstance(value, bool):
        raise ValueError("%s must be an integer amount" % field)
    if isinstance(value, int):
        amount = value
    elif isinstance(value, str) and value.isdigit():
        amount = int(value)
    else:
        raise ValueError("%s must be an integer amount" % field)
    if amount < 0 or amount > MAX_AMOUNT:
        raise ValueError("%s is out of range" % field)
    return amount


def _decode_address(text):
    """Read a Q address or a hex address. The app uses 64-byte addresses."""
    value = str(text or "").strip()
    if value.lower().startswith("q"):
        value = value[1:]
    address = bytes.fromhex(value)
    if len(address) not in (32, 64):
        raise ValueError("address must be 32 or 64 bytes")
    return address


def _qsc(shor):
    return "%.4f QSC" % (int(shor) / 1e9)


def _friendly_rpc(exc):
    code = exc.code() if isinstance(exc, grpc.RpcError) else None
    if code == grpc.StatusCode.UNAVAILABLE:
        return ("cannot reach the node. Check that the node is online and "
                "that its public gRPC API accepts connections.")
    if code == grpc.StatusCode.DEADLINE_EXCEEDED:
        return "the node did not answer in time"
    if code == grpc.StatusCode.PERMISSION_DENIED:
        return "the node refused this request"
    if code == grpc.StatusCode.RESOURCE_EXHAUSTED:
        return "the node is busy. Try again in a moment."
    return "the node call failed"


def _net_amount(tx, address):
    """Signed change of one address in a transaction, in shors."""
    amount = 0
    from_address = bytes(tx.addr_from)
    addresses_to = getattr(tx, "addrs_to", None)
    if addresses_to:
        if from_address == address:
            amount -= int(tx.total_amount) + int(tx.fee)
        for index, addr in enumerate(addresses_to):
            if bytes(addr) == address:
                amount += int(tx.amounts[index])
    else:
        to_address = getattr(tx, "addr_to", None)
        if to_address is not None and bytes(to_address) == address:
            amount += int(getattr(tx, "amount", 0))
        if from_address == address:
            amount -= int(tx.fee)
    return amount


def _history(stub, address, limit=20):
    request_pb = qsc_pb2.GetTransactionsByAddressReq(
        address=address, item_per_page=max(1, min(int(limit), MAX_PAGE_ITEMS)),
        page_number=1)
    resp = rpc_call(stub.GetTransactionsByAddress, request_pb)
    rows = []
    for detail in resp.transactions_detail:
        try:
            tx = Transaction.from_pbdata(detail.tx)
        except Exception:
            continue
        txhash = bytes(getattr(tx, "txhash", b"")).hex()
        if not txhash:
            continue
        incoming = any(bytes(addr) == address
                       for addr in getattr(tx, "addrs_to", []))
        if incoming:
            counterparty = bytes(getattr(tx, "addr_from", b""))
            if not counterparty:
                try:
                    counterparty = stateless_address_from_pk(bytes(tx.public_key))
                except Exception:
                    counterparty = b""
        else:
            tos = getattr(tx, "addrs_to", [])
            counterparty = bytes(tos[0]) if tos else b""
        rows.append({
            "hash": txhash,
            "direction": "in" if incoming else "out",
            "amount": _net_amount(tx, address),
            "counterparty": (address_to_string(counterparty)
                             if counterparty else ""),
            "timestamp": int(detail.timestamp),
            "confirmations": int(detail.confirmations),
            "block": int(detail.block_number),
        })
    rows.sort(key=lambda row: row["timestamp"], reverse=True)
    return rows


def _account_state(stub, address):
    request_pb = qsc_pb2.GetAddressStateReq(
        address=address, exclude_ots_bitfield=True,
        exclude_transaction_hashes=True)
    state = rpc_call(stub.GetOptimizedAddressState, request_pb).state
    return {
        "balance": int(state.balance),
        "nonce": int(state.nonce),
        "staked": int(getattr(state, "staked_balance", 0) or 0),
        "unbonding": int(getattr(state, "unbonding_balance", 0) or 0),
        "unbonding_height": int(getattr(state, "unbonding_height", 0) or 0),
        "pending_reward": int(getattr(state, "pending_reward", 0) or 0),
        "transaction_count": int(getattr(state, "transaction_hash_count", 0) or 0),
    }


def _node_status(stub):
    info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
    return {
        "height": int(info.block_height),
        "finalized_height": int(getattr(info, "finalized_height", 0) or 0),
        "base_fee": int(getattr(info, "base_fee", 0) or 0),
        "synced": int(info.state) == qsc_pb2.NodeInfo.SYNCED,
        "version": str(getattr(info, "version", "") or ""),
        "network_id": str(getattr(info, "network_id", "") or ""),
    }


def _name_signature_scheme(tx, pk, height):
    """Write the consensus scheme id into the transaction, as the node does."""
    scheme = scheme_from_public_key(pk)
    if scheme is None:
        raise ValueError("unsupported public key for signing")
    tx._data.signature_scheme = (scheme_id(scheme)
                                 if height >= scheme_tag_activation_height()
                                 else 0)
    return scheme


def create_app(stub, endpoint_text="127.0.0.1:19009"):
    here = Path(__file__).resolve().parent
    static_dir = here / "static"
    # Flask's own static route would take over /assets and answer 404 for the
    # files this app vets by name, so static handling is off and done below.
    app = Flask(__name__, static_folder=None)
    # Largest legitimate body is a signed SLH-DSA transfer (~45 KB base64).
    app.config.update(MAX_CONTENT_LENGTH=128 * 1024,
                      JSON_SORT_KEYS=False)
    app.json.ensure_ascii = False

    @app.get("/")
    def index():
        return send_from_directory(static_dir, "index.html", max_age=0)

    @app.get("/manifest.webmanifest")
    def manifest():
        return send_from_directory(static_dir, "manifest.webmanifest",
                                   mimetype="application/manifest+json",
                                   max_age=3600)

    @app.get("/sw.js")
    def service_worker():
        response = send_from_directory(static_dir, "sw.js",
                                       mimetype="application/javascript",
                                       max_age=0)
        response.headers["Service-Worker-Allowed"] = "/"
        return response

    @app.get("/assets/<path:name>")
    def asset(name):
        if name not in ASSET_CACHE:
            return jsonify({"error": "not found"}), 404
        # A short cache keeps an update from being served stale for a day.
        return send_from_directory(static_dir / "assets", name, max_age=300)

    @app.get("/assets/icons/<path:name>")
    def icon(name):
        if not name.endswith((".png", ".svg")) or "/" in name or name.startswith("."):
            return jsonify({"error": "not found"}), 404
        return send_from_directory(static_dir / "icons", name, max_age=86400)

    @app.get("/api/config")
    def api_config():
        # The node endpoint is operator infrastructure; the browser does not
        # need it and it is not disclosed.
        return jsonify({
            "version": APP_VERSION,
            "schemes": list(CREATE_SCHEMES),
        })

    @app.post("/api/overview")
    def api_overview():
        # POST body, not a query string: addresses must not land in proxy
        # and server access logs next to client IPs.
        data = request.get_json(silent=True) or {}
        try:
            address = _decode_address(data.get("address", ""))
        except Exception:
            return jsonify({"error": "invalid address"}), 400
        try:
            node = _node_status(stub)
            account = _account_state(stub, address)
        except Exception as exc:
            # Never mask a failed read as a zero balance.
            return jsonify({"error": _friendly_rpc(exc)}), 502
        warning = ""
        try:
            rows = _history(stub, address)
        except Exception as exc:
            rows = []
            warning = _friendly_rpc(exc)
        # Amounts as decimal strings: JSON numbers lose precision >2^53.
        account = {key: str(value) for key, value in account.items()}
        for row in rows:
            row["amount"] = str(row["amount"])
        payload = {
            "address": address_to_string(address),
            "node": node,
            "account": account,
            "history": rows,
        }
        if warning:
            payload["warning"] = warning
        return jsonify(payload)

    @app.post("/api/transfer/prepare")
    def transfer_prepare():
        try:
            data = request.get_json(silent=True) or {}
            pk = bytes.fromhex(str(data.get("pk", "")).replace("0x", ""))
            if len(pk) not in (64, 1312, 1952, 2592):
                raise ValueError("unsupported public key size")
            to_addr = address_from_string(str(data.get("to", "")))
            amount = _parse_amount(data.get("amount", 0), "amount")
            fee = _parse_amount(data.get("fee", 0), "fee")
            if amount <= 0:
                raise ValueError("amount must be positive")
            from_addr = stateless_address_from_pk(pk)
            given_from = data.get("from")
            if given_from and address_from_string(str(given_from)) != from_addr:
                raise ValueError("from address does not match the public key")

            info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
            if int(info.state) != qsc_pb2.NodeInfo.SYNCED:
                return jsonify({"error": "the node is not synced yet"}), 503
            height = int(info.block_height) + 1
            base_fee = int(getattr(info, "base_fee", 0) or 0)

            def build(requested_fee):
                req = qsc_pb2.TransferCoinsReq(
                    master_addr=b"", addresses_to=[to_addr], amounts=[amount],
                    fee=requested_fee, message_data=b"", xmss_pk=pk)
                resp = rpc_call(stub.TransferCoins, req)
                built = Transaction.from_pbdata(
                    resp.extended_transaction_unsigned.tx)
                built._data.version = tx_version_at(height)
                _name_signature_scheme(built, pk, height)
                return built

            tx = build(fee)
            if base_fee and int(tx.fee) < base_fee * int(tx.size):
                tx = build(base_fee * (int(tx.size) + 4))
            # The node builds the unsigned tx; verify it is exactly the
            # transfer that was asked for before handing it to the browser
            # (which verifies again before signing).
            if (bytes(tx.master_addr) or bytes(tx.PK) != pk
                    or [bytes(a) for a in tx.addrs_to] != [to_addr]
                    or [int(a) for a in tx.amounts] != [amount]
                    or bytes(tx.message_data)):
                return jsonify(
                    {"error": "the node returned a different transaction"}), 502
            state = rpc_call(stub.GetAddressState,
                             qsc_pb2.GetAddressStateReq(address=from_addr)).state
            tx._data.nonce = int(state.nonce) + 1
            chain_id = chainid.signing_chain_id(height)
            signable = tx.get_signable_hash(chain_id)
            return jsonify({
                "tx": base64.b64encode(tx.pbdata.SerializeToString()).decode("ascii"),
                "hash": signable.hex(),
                "chain_id": bytes(chain_id).hex(),
                "height": height,
                "from": address_to_string(from_addr),
                "nonce": str(int(tx.nonce)),
                "fee": str(int(tx.fee)),
                "size": int(tx.size),
                "base_fee": str(base_fee),
                "balance": str(int(state.balance)),
            })
        except Exception as exc:
            if isinstance(exc, grpc.RpcError):
                return jsonify({"error": _friendly_rpc(exc)}), 502
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/transfer/submit")
    def transfer_submit():
        try:
            data = request.get_json(silent=True) or {}
            pb = qsc_pb2.Transaction()
            pb.ParseFromString(base64.b64decode(
                str(data.get("tx", "")), validate=True))
            tx = Transaction.from_pbdata(pb)
            # Only plain transfers this wallet prepared may be relayed.
            if tx.type != "transfer" or bytes(tx.master_addr):
                raise ValueError("only transfer transactions can be submitted")
            scheme = scheme_from_public_key(bytes(tx.PK))
            if scheme is None:
                raise ValueError("unsupported public key")
            if int(tx.signature_scheme) != scheme_id(scheme):
                raise ValueError("signature scheme does not match the public key")
            signature = bytes.fromhex(
                str(data.get("signature", "")).replace("0x", ""))
            if len(signature) != SLHDSA_SCHEMES[scheme].SIGNATURE_SIZE:
                raise ValueError("invalid signature length")
            tx._data.signature = signature
            info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
            height = int(info.block_height) + 1
            chain_id = chainid.signing_chain_id(height)
            tx._data.transaction_hash = tx.generate_txhash(chain_id)
            # No retry: a repeated push of the same signed tx is at best
            # noise and at worst a duplicate-submission confusion.
            resp = rpc_call(stub.PushTransaction,
                            qsc_pb2.PushTransactionReq(
                                transaction_signed=tx.pbdata),
                            retries=1)
            code = qsc_pb2.PushTransactionResp.ResponseCode.Name(resp.error_code)
            return jsonify({
                "code": code,
                "description": resp.error_description,
                "txhash": bytes(resp.tx_hash).hex(),
                "submitted": code == "SUBMITTED",
            })
        except Exception as exc:
            if isinstance(exc, grpc.RpcError):
                return jsonify({"error": _friendly_rpc(exc)}), 502
            return jsonify({"error": str(exc)}), 400

    rate_hits = defaultdict(deque)
    rate_lock = threading.Lock()
    trust_proxy = os.environ.get("QSC_TRUST_PROXY") == "1"

    def client_key():
        # Only honour X-Forwarded-For when the operator says a trusted
        # proxy (which overwrites the header) sits in front of the relay.
        if trust_proxy:
            forwarded = request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[0].strip()
        return request.remote_addr or "unknown"

    @app.before_request
    def protect_api():
        if request.path.startswith("/api/"):
            limit = RATE_LIMITS.get(request.path, 60)
            now = time.monotonic()
            key = (client_key(), request.path)
            with rate_lock:
                hits = rate_hits[key]
                while hits and hits[0] <= now - 60:
                    hits.popleft()
                if len(hits) >= limit:
                    return jsonify(
                        {"error": "too many requests. Try again shortly."}), 429
                hits.append(now)
                if len(rate_hits) > 10000:
                    for stale in [k for k, v in rate_hits.items() if not v]:
                        del rate_hits[stale]
        if request.method == "POST" and request.path.startswith("/api/"):
            # A custom header makes cross-site form posts fail. The API has no
            # cookies or sessions, so a CSRF token would add nothing.
            if request.headers.get("X-QSC-Wallet") != "1":
                return jsonify({"error": "missing request header"}), 403
        return None

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
            "style-src 'self' "
            "'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
            "font-src 'self'; manifest-src 'self'; worker-src 'self'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
            "object-src 'none'")
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"error": "request body is too large"}), 413

    return app


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Mobile-first QSC wallet (keys stay in the browser)")
    parser.add_argument("--rpc-host", default=DEFAULT_RPC_HOST)
    parser.add_argument("--rpc-port", type=int, default=DEFAULT_RPC_PORT)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    return parser.parse_args()


def main():
    args = parse_arguments()
    from qsc.core.misc.grpc_config import channel
    channel = channel("%s:%d" % (args.rpc_host, args.rpc_port))
    app = create_app(
        qsc_pb2_grpc.PublicAPIStub(channel),
        endpoint_text="%s:%d" % (args.rpc_host, args.rpc_port))
    if args.bind not in ("127.0.0.1", "::1", "localhost"):
        print("warning: binding %s exposes the relay on plain HTTP; "
              "put it behind HTTPS" % args.bind)
    serve(app, host=args.bind, port=args.port, threads=8,
          connection_limit=100, channel_timeout=30)


if __name__ == "__main__":
    main()
