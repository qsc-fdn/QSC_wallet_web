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

Wallet creation and 24-word recovery derive the key pair with the node's own
BIP39 code. The phrase and the key are returned in the response and are never
stored on the server.

Run:

    qsc-wallet-web --rpc-host 127.0.0.1 --rpc-port 19009

The node must accept gRPC on that address. The browser never talks to the node
directly; it only talks to this app.
"""
import argparse
import base64
import os
import time
from pathlib import Path

import grpc
from flask import Flask, jsonify, request, send_from_directory
from waitress import serve

from qsc.core import chainid
from qsc.core.txs.Transaction import Transaction, scheme_tag_activation_height
from qsc.crypto import bip39
from qsc.crypto.address import (address_from_pk as stateless_address_from_pk,
                                address_from_string, address_to_string)
from qsc.crypto.bip39_derivation import derive_keypair
from qsc.crypto.slhdsa import SCHEMES as SLHDSA_SCHEMES, \
    scheme_from_public_key, scheme_id
from qsc.generated import qsc_pb2, qsc_pb2_grpc

APP_VERSION = "0.1.0"
DEFAULT_RPC_HOST = "127.0.0.1"
DEFAULT_RPC_PORT = 19009
RPC_TIMEOUT = int(os.environ.get("QSC_RPC_TIMEOUT", "60"))
RPC_RETRIES = int(os.environ.get("QSC_RPC_RETRIES", "3"))
MAX_PAGE_ITEMS = 50

TRANSIENT_RPC = {grpc.StatusCode.DEADLINE_EXCEEDED,
                 grpc.StatusCode.UNAVAILABLE,
                 grpc.StatusCode.RESOURCE_EXHAUSTED}

CREATE_SCHEMES = tuple(s for s in ("ml_dsa_44", "ml_dsa_65", "ml_dsa_87",
                                   "slh_dsa_sha2_256s")
                       if s in SLHDSA_SCHEMES)

STATIC_FILES = ("index.html", "manifest.webmanifest", "sw.js")
ASSET_CACHE = ("styles.css", "app.js", "i18n.js", "bip39.js", "qsc_pq.js",
               "sphincs.js", "wallet_crypto.js", "qrcode.js")


def rpc_call(fn, *args, **kwargs):
    """Run one node call, retrying only transient failures."""
    kwargs.setdefault("timeout", RPC_TIMEOUT)
    last = None
    for attempt in range(RPC_RETRIES):
        try:
            return fn(*args, **kwargs)
        except grpc.RpcError as exc:
            last = exc
            if exc.code() not in TRANSIENT_RPC:
                raise
            if attempt + 1 < RPC_RETRIES:
                time.sleep(0.75 * (attempt + 1))
    raise last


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
    detail = getattr(exc, "details", lambda: "")()
    return detail or "the node call failed"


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
    app.config.update(MAX_CONTENT_LENGTH=2 * 1024 * 1024,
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
        return jsonify({
            "version": APP_VERSION,
            "endpoint": endpoint_text,
            "schemes": list(CREATE_SCHEMES),
        })

    def _key_payload(key, scheme, index, phrase):
        return {
            "mnemonic": phrase,
            "address": key.qaddress,
            "pk": key.pk.hex(),
            "hexseed": key.hexseed,
            "scheme": scheme,
            "index": index,
        }

    @app.post("/api/wallet/create")
    def wallet_create():
        data = request.get_json(silent=True) or {}
        scheme = str(data.get("scheme", "ml_dsa_44"))
        if scheme not in CREATE_SCHEMES:
            return jsonify({"error": "unsupported signature scheme"}), 400
        try:
            phrase = bip39.generate_mnemonic()
            key = derive_keypair(phrase, scheme, 0, "")
            return jsonify(_key_payload(key, scheme, 0, phrase))
        except Exception as exc:
            return jsonify({"error": "wallet creation failed: %s" % exc}), 500

    @app.post("/api/wallet/recover")
    def wallet_recover():
        data = request.get_json(silent=True) or {}
        scheme = str(data.get("scheme", "ml_dsa_44"))
        if scheme not in CREATE_SCHEMES:
            return jsonify({"error": "unsupported signature scheme"}), 400
        phrase = bip39.normalize_mnemonic(str(data.get("mnemonic", "")))
        words = phrase.split(" ") if phrase else []
        if len(words) != bip39.WORD_COUNT:
            return jsonify({"error": "A recovery phrase must have 24 words."}), 400
        for position, word in enumerate(words):
            if word not in bip39.WORD_INDEX:
                return jsonify({
                    "error": "Word %d is not in the BIP39 word list." % (position + 1)
                }), 400
        try:
            bip39.mnemonic_to_entropy(phrase)
        except ValueError:
            return jsonify({
                "error": "The recovery phrase checksum is not valid."
            }), 400
        try:
            index = data.get("index", 0)
            if isinstance(index, (bool, float)):
                raise ValueError("index")
            index = int(index)
            if index < 0 or index > 0xFFFFFFFF:
                raise ValueError("index")
        except (TypeError, ValueError):
            return jsonify({
                "error": "Key index must be between 0 and 4294967295."
            }), 400
        passphrase = str(data.get("passphrase", "") or "")
        try:
            key = derive_keypair(phrase, scheme, index, passphrase)
            return jsonify(_key_payload(key, scheme, index, phrase))
        except Exception as exc:
            return jsonify({"error": "wallet recovery failed: %s" % exc}), 500

    @app.post("/api/wallet/address-from-pk")
    def wallet_address_from_pk():
        try:
            data = request.get_json(silent=True) or {}
            pk = bytes.fromhex(str(data.get("pk", "")).replace("0x", ""))
            if len(pk) not in (64, 1312, 1952, 2592):
                raise ValueError("unsupported public-key length")
            address = stateless_address_from_pk(pk)
            scheme = scheme_from_public_key(pk)
            return jsonify({
                "address": address_to_string(address),
                "scheme": getattr(scheme, "name", "") if scheme else "",
            })
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/overview")
    def api_overview():
        try:
            address = _decode_address(request.args.get("address", ""))
        except Exception as exc:
            return jsonify({"error": "invalid address: %s" % exc}), 400
        try:
            node = _node_status(stub)
        except Exception as exc:
            return jsonify({"error": _friendly_rpc(exc)}), 502
        warning = ""
        try:
            account = _account_state(stub, address)
        except Exception as exc:
            account = {"balance": 0, "nonce": 0, "staked": 0, "unbonding": 0,
                       "unbonding_height": 0, "pending_reward": 0,
                       "transaction_count": 0}
            warning = _friendly_rpc(exc)
        try:
            rows = _history(stub, address)
        except Exception as exc:
            rows = []
            warning = warning or _friendly_rpc(exc)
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
            pk_hex = str(data.get("pk", "")).replace("0x", "")
            pk = bytes.fromhex(pk_hex)
            if len(pk) not in (64, 1312, 1952, 2592):
                raise ValueError("unsupported public key size")
            to_addr = address_from_string(str(data.get("to", "")))
            amount = int(data.get("amount", 0))
            fee = int(data.get("fee", 0))
            if amount <= 0:
                raise ValueError("amount must be positive")
            if fee < 0:
                raise ValueError("fee must be >= 0")
            from_addr = stateless_address_from_pk(pk)
            given_from = data.get("from")
            if given_from and address_from_string(str(given_from)) != from_addr:
                raise ValueError("from address does not match the public key")

            info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
            base_fee = int(getattr(info, "base_fee", 0) or 0)
            req = qsc_pb2.TransferCoinsReq(
                master_addr=b"", addresses_to=[to_addr], amounts=[amount],
                fee=fee, message_data=b"", xmss_pk=pk)
            resp = rpc_call(stub.TransferCoins, req)
            tx = Transaction.from_pbdata(
                resp.extended_transaction_unsigned.tx)
            height = int(info.block_height) + 1
            _name_signature_scheme(tx, pk, height)
            if base_fee and int(tx.fee) < base_fee * int(tx.size):
                req.fee = base_fee * (int(tx.size) + 4)
                resp = rpc_call(stub.TransferCoins, req)
                tx = Transaction.from_pbdata(
                    resp.extended_transaction_unsigned.tx)
                _name_signature_scheme(tx, pk, height)
            state = rpc_call(stub.GetAddressState,
                             qsc_pb2.GetAddressStateReq(address=from_addr)).state
            tx._data.nonce = int(state.nonce) + 1
            chain_id = chainid.signing_chain_id(height)
            signable = tx.get_signable_hash(chain_id)
            return jsonify({
                "tx": base64.b64encode(tx.pbdata.SerializeToString()).decode("ascii"),
                "hash": signable.hex(),
                "from": address_to_string(from_addr),
                "nonce": int(tx.nonce),
                "fee": int(tx.fee),
                "size": int(tx.size),
                "base_fee": base_fee,
                "balance": int(state.balance),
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
            pb.ParseFromString(base64.b64decode(str(data.get("tx", ""))))
            tx = Transaction.from_pbdata(pb)
            tx._data.signature = bytes.fromhex(
                str(data.get("signature", "")).replace("0x", ""))
            info = rpc_call(stub.GetNodeState, qsc_pb2.GetNodeStateReq()).info
            height = int(info.block_height) + 1
            chain_id = chainid.signing_chain_id(height)
            tx._data.transaction_hash = tx.generate_txhash(chain_id)
            resp = rpc_call(stub.PushTransaction,
                            qsc_pb2.PushTransactionReq(
                                transaction_signed=tx.pbdata))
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

    @app.before_request
    def protect_api():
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
    serve(app, host=args.bind, port=args.port)


if __name__ == "__main__":
    main()
