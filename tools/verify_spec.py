#!/usr/bin/env python3
"""
MeshVault v1 Reference Cryptographic & Sync Spec Verifier.

Generates and cryptographically validates `spec/test-vectors/v1_golden_vectors.json`
using independent reference implementations (argon2-cffi, cryptography, pynacl, blake3)
matching `docs/CRYPTO_SPEC.md` and `crates/meshvault-crypto` byte-for-byte.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from blake3 import blake3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.signing import SigningKey, VerifyKey

VECTORS_PATH = Path(__file__).resolve().parent.parent / "spec" / "test-vectors" / "v1_golden_vectors.json"


def padded_chunk_len(plain_len: int) -> int:
    if plain_len == 0:
        return 256
    if plain_len <= 4096:
        return ((plain_len + 511) // 512) * 512
    return ((plain_len + 4095) // 4096) * 4096


def padded_pack_len(body_len: int) -> int:
    if body_len == 0:
        return 65536
    return ((body_len + 65535) // 65536) * 65536


def derive_argon2id(password: bytes, salt: bytes, mem_kib: int, time_cost: int, lanes: int) -> bytes:
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=time_cost,
        memory_cost=mem_kib,
        parallelism=lanes,
        hash_len=32,
        type=Type.ID,
        version=19,
    )


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_subkeys(vault_root_key: bytes, vault_id: bytes) -> dict[str, bytes]:
    labels = {
        "k_vault_db": b"mv:v1:vault_db",
        "k_media_master": b"mv:v1:media_master",
        "k_dedup": b"mv:v1:dedup_hash",
        "k_cdc_seed": b"mv:v1:cdc_seed",
        "k_pack_index": b"mv:v1:pack_index",
        "k_snapshot": b"mv:v1:snapshot_aead",
        "k_cloud_escrow": b"mv:v1:cloud_escrow",
        "k_p2p_psk": b"mv:v1:p2p_psk",
    }
    return {name: hkdf_sha512(vault_root_key, vault_id, info, 32) for name, info in labels.items()}


def chunk_id_keyed(k_dedup: bytes, plaintext: bytes) -> bytes:
    assert len(k_dedup) == 32
    return blake3(plaintext, key=k_dedup).digest()


def chunk_aad(vault_id: bytes, chunk_id: bytes, flags: int, plain_len: int, pad_len: int) -> bytes:
    assert len(vault_id) == 16
    assert len(chunk_id) == 32
    return b"MVCH\x01" + bytes([flags]) + b"\x00\x00" + vault_id + chunk_id + struct.pack("<II", plain_len, pad_len)


def seal_chunk(
    key: bytes,
    vault_id: bytes,
    chunk_id: bytes,
    plaintext: bytes,
    nonce: bytes,
    flags: int = 0,
) -> bytes:
    assert len(key) == 32
    assert len(nonce) == 24
    plain_len = len(plaintext)
    target = padded_chunk_len(plain_len)
    pad_len = target - plain_len
    padded = plaintext + (b"\x00" * pad_len)
    aad = chunk_aad(vault_id, chunk_id, flags, plain_len, pad_len)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(padded, aad, nonce, key)
    header = b"MVCH\x01" + bytes([flags]) + b"\x00\x00" + struct.pack("<II", plain_len, pad_len) + nonce
    assert len(header) == 40
    return header + ct


def open_chunk(key: bytes, vault_id: bytes, chunk_id: bytes, envelope: bytes) -> bytes:
    if len(envelope) < 40 + 16:
        raise ValueError("MVCH envelope truncated")
    if envelope[:4] != b"MVCH" or envelope[4] != 1:
        raise ValueError("Invalid MVCH magic/version")
    flags = envelope[5]
    plain_len, pad_len = struct.unpack("<II", envelope[8:16])
    nonce = envelope[16:40]
    ct = envelope[40:]
    aad = chunk_aad(vault_id, chunk_id, flags, plain_len, pad_len)
    padded = crypto_aead_xchacha20poly1305_ietf_decrypt(ct, aad, nonce, key)
    if len(padded) != plain_len + pad_len:
        raise ValueError("Decrypted length mismatch")
    if padded[plain_len:] != b"\x00" * pad_len:
        raise ValueError("Non-zero padding bytes")
    return padded[:plain_len]


def seal_pack(
    k_pack_index: bytes,
    vault_id: bytes,
    pack_id: bytes,
    entries: list[tuple[bytes, int, bytes]],
    nonce: bytes,
) -> bytes:
    assert len(k_pack_index) == 32
    assert len(vault_id) == 16
    assert len(pack_id) == 32
    assert len(nonce) == 24

    toc = bytearray(struct.pack("<I", len(entries)))
    data = bytearray()
    for entry_id, kind, payload in entries:
        assert len(entry_id) == 32
        offset = len(data)
        toc.extend(entry_id)
        toc.extend(struct.pack("<II B 3x", offset, len(payload), kind))
        data.extend(payload)

    body_unpadded = bytes(toc) + bytes(data)
    bucket_len = padded_pack_len(len(body_unpadded))
    body_padded = body_unpadded + (b"\x00" * (bucket_len - len(body_unpadded)))

    aad = b"MVPK\x01\x00\x00\x00" + vault_id + pack_id + struct.pack("<I", bucket_len)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(body_padded, aad, nonce, k_pack_index)
    header = b"MVPK\x01\x00\x00\x00" + struct.pack("<I", bucket_len) + nonce
    assert len(header) == 36
    return header + ct


def open_pack(
    k_pack_index: bytes,
    vault_id: bytes,
    pack_id: bytes,
    envelope: bytes,
) -> list[tuple[bytes, int, bytes]]:
    if len(envelope) < 36 + 16:
        raise ValueError("MVPK envelope truncated")
    if envelope[:8] != b"MVPK\x01\x00\x00\x00":
        raise ValueError("Invalid MVPK header")
    (bucket_len,) = struct.unpack("<I", envelope[8:12])
    nonce = envelope[12:36]
    aad = b"MVPK\x01\x00\x00\x00" + vault_id + pack_id + struct.pack("<I", bucket_len)
    body = crypto_aead_xchacha20poly1305_ietf_decrypt(envelope[36:], aad, nonce, k_pack_index)
    if len(body) != bucket_len:
        raise ValueError("Pack bucket length mismatch")
    (count,) = struct.unpack("<I", body[:4])
    toc_end = 4 + count * 44
    data_slice = body[toc_end:]
    out = []
    for idx in range(count):
        rec = body[4 + idx * 44 : 4 + (idx + 1) * 44]
        entry_id = rec[:32]
        offset, length, kind = struct.unpack("<IIB3x", rec[32:44])
        out.append((entry_id, kind, data_slice[offset : offset + length]))
    return out


def snapshot_signing_message(
    vault_id: bytes,
    device_id: bytes,
    seq_no: int,
    hlc_wall_ms: int,
    hlc_logical: int,
    hlc_node_id: int,
    prev_heads: list[bytes],
    encrypted_ops: bytes,
) -> bytes:
    sorted_heads = sorted(prev_heads)
    prev_hash = blake3(b"".join(sorted_heads)).digest()
    ops_hash = blake3(encrypted_ops).digest()
    return (
        b"MVSNAP\x01"
        + vault_id
        + device_id
        + struct.pack("<Q", seq_no)
        + struct.pack("<QIQ", hlc_wall_ms, hlc_logical, hlc_node_id)
        + prev_hash
        + ops_hash
    )


def totp_sha1(secret: bytes, unix_seconds: int, period: int = 30, digits: int = 6) -> str:
    counter = unix_seconds // period
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def compute_sas_digits(vault_id_str: str, vk_hex_a: str, vk_hex_b: str) -> str:
    first, second = sorted([vk_hex_a.lower(), vk_hex_b.lower()])
    msg = f"MVP2P-SAS-V1:{vault_id_str.lower()}:{first}:{second}".encode("utf-8")
    digest = hashlib.sha256(msg).digest()
    num = (struct.unpack(">I", digest[:4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{num // 1000:03d} {num % 1000:03d}"


def build_golden_vectors() -> dict[str, Any]:
    password = b"correct-horse-cachyos-meshvault-2026!"
    salt = bytes(range(1, 33))
    # Light test-vector Argon2id params (fast in unit tests while testing exact Argon2id v19)
    # Production default profile params are also recorded in metadata.
    mem_kib, time_cost, lanes = 1024, 2, 2
    master_kek = derive_argon2id(password, salt, mem_kib, time_cost, lanes)

    vault_id = bytes.fromhex("7b9c1f2e3a4b5c6d8e9f0a1b2c3d4e5f")
    vault_root_key = bytes.fromhex("102132435465768798a9bacbdcedfe0f112233445566778899aabbccddeeff00")
    subkeys = derive_subkeys(vault_root_key, vault_id)

    asset_id = bytes.fromhex("aa11bb22cc33dd44ee55ff6677889900")
    file_key = hkdf_sha512(subkeys["k_media_master"], asset_id, b"mv:v1:file_key", 32)

    plaintext = b"MeshVault golden test payload: zero-knowledge passwords + 4K seekable gallery."
    c_id = chunk_id_keyed(subkeys["k_dedup"], plaintext)
    chunk_nonce = bytes.fromhex("242322212019181716151413121110090807060504030201")
    chunk_env = seal_chunk(file_key, vault_id, c_id, plaintext, chunk_nonce, flags=0)

    pack_id = bytes.fromhex("9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0")
    pack_nonce = bytes.fromhex("0102030405060708090a0b0c0d0e0f101112131415161718")
    thumb_id = bytes.fromhex("1111111111111111111111111111111111111111111111111111111111111111")
    thumb_bytes = b"RIFF\x18\x00\x00\x00WEBPVP8L"
    pack_env = seal_pack(
        subkeys["k_pack_index"],
        vault_id,
        pack_id,
        [(c_id, 0, chunk_env), (thumb_id, 1, thumb_bytes)],
        pack_nonce,
    )

    device_id = bytes.fromhex("deadbeefcafebabe1234567890abcdef")
    sk_seed = bytes.fromhex("42" * 32)
    signing_key = SigningKey(sk_seed)
    prev_head = bytes.fromhex("ab" * 32)
    enc_ops = b"\xca\xfe\xba\xbe\x01\x02\x03\x04"
    snap_msg = snapshot_signing_message(
        vault_id=vault_id,
        device_id=device_id,
        seq_no=7,
        hlc_wall_ms=1795924762000,
        hlc_logical=3,
        hlc_node_id=0x1122334455667788,
        prev_heads=[prev_head],
        encrypted_ops=enc_ops,
    )
    snap_sig = signing_key.sign(snap_msg).signature

    # RFC 6238 ASCII secret "12345678901234567890" -> 8-digit at t=59 is 94287082
    rfc_secret = b"12345678901234567890"

    return {
        "spec_version": "mv-v1",
        "production_argon2id_defaults": {
            "desktop": {"memory_kib": 65536, "iterations": 3, "parallelism": 4},
            "mobile": {"memory_kib": 32768, "iterations": 4, "parallelism": 2},
        },
        "kdf_argon2id": {
            "password_utf8": password.decode(),
            "salt_hex": salt.hex(),
            "memory_kib": mem_kib,
            "iterations": time_cost,
            "parallelism": lanes,
            "master_kek_hex": master_kek.hex(),
        },
        "hkdf_subkeys": {
            "vault_id_hex": vault_id.hex(),
            "vault_root_key_hex": vault_root_key.hex(),
            "subkeys_hex": {k: v.hex() for k, v in subkeys.items()},
            "asset_id_hex": asset_id.hex(),
            "file_key_hex": file_key.hex(),
        },
        "chunk_envelope": {
            "plaintext_utf8": plaintext.decode(),
            "chunk_id_hex": c_id.hex(),
            "nonce_hex": chunk_nonce.hex(),
            "padded_total_len": padded_chunk_len(len(plaintext)),
            "envelope_hex": chunk_env.hex(),
        },
        "pack_container": {
            "pack_id_hex": pack_id.hex(),
            "nonce_hex": pack_nonce.hex(),
            "thumb_id_hex": thumb_id.hex(),
            "thumb_hex": thumb_bytes.hex(),
            "envelope_len": len(pack_env),
            "envelope_blake3_hex": blake3(pack_env).hexdigest(),
            "envelope_hex": pack_env.hex(),
        },
        "snapshot_signature": {
            "device_id_hex": device_id.hex(),
            "signing_seed_hex": sk_seed.hex(),
            "verifying_key_hex": signing_key.verify_key.encode().hex(),
            "seq_no": 7,
            "hlc_wall_ms": 1795924762000,
            "hlc_logical": 3,
            "hlc_node_id_hex": f"{0x1122334455667788:016x}",
            "prev_heads_hex": [prev_head.hex()],
            "encrypted_ops_hex": enc_ops.hex(),
            "canonical_message_hex": snap_msg.hex(),
            "ed25519_signature_hex": snap_sig.hex(),
        },
        "totp_rfc6238": {
            "secret_ascii": rfc_secret.decode(),
            "unix_time": 59,
            "digits_8": totp_sha1(rfc_secret, 59, period=30, digits=8),
            "digits_6": totp_sha1(rfc_secret, 59, period=30, digits=6),
        },
        "p2p_sas_v1": {
            "vault_id_str": "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f",
            "vk_hex_a": "11" * 32,
            "vk_hex_b": "ab" * 32,
            "sas_digits": compute_sas_digits(
                "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f", "11" * 32, "ab" * 32
            ),
        },
    }


def verify_vectors(vectors: dict[str, Any]) -> None:
    assert vectors["spec_version"] == "mv-v1"

    # 1. Argon2id
    kdf = vectors["kdf_argon2id"]
    kek = derive_argon2id(
        kdf["password_utf8"].encode(),
        bytes.fromhex(kdf["salt_hex"]),
        kdf["memory_kib"],
        kdf["iterations"],
        kdf["parallelism"],
    )
    assert kek.hex() == kdf["master_kek_hex"], "Argon2id mismatch"

    # 2. HKDF-SHA512 subkeys + file_key
    hk = vectors["hkdf_subkeys"]
    vault_id = bytes.fromhex(hk["vault_id_hex"])
    vrk = bytes.fromhex(hk["vault_root_key_hex"])
    subkeys = derive_subkeys(vrk, vault_id)
    for name, expected_hex in hk["subkeys_hex"].items():
        assert subkeys[name].hex() == expected_hex, f"HKDF mismatch for {name}"
    file_key = hkdf_sha512(
        subkeys["k_media_master"],
        bytes.fromhex(hk["asset_id_hex"]),
        b"mv:v1:file_key",
        32,
    )
    assert file_key.hex() == hk["file_key_hex"], "FileKey mismatch"

    # 3. MVCH Chunk Envelope + Tamper rejection
    ch = vectors["chunk_envelope"]
    pt = ch["plaintext_utf8"].encode()
    c_id = chunk_id_keyed(subkeys["k_dedup"], pt)
    assert c_id.hex() == ch["chunk_id_hex"], "Keyed BLAKE3 chunk ID mismatch"
    env = bytes.fromhex(ch["envelope_hex"])
    assert open_chunk(file_key, vault_id, c_id, env) == pt, "Chunk decrypt mismatch"

    # Verify AAD binding rejects wrong chunk_id / wrong vault_id / bit flip
    wrong_cid = bytes([c_id[0] ^ 0xFF]) + c_id[1:]
    for bad_call in [
        lambda: open_chunk(file_key, vault_id, wrong_cid, env),
        lambda: open_chunk(file_key, bytes(16), c_id, env),
        lambda: open_chunk(file_key, vault_id, c_id, env[:-1] + bytes([env[-1] ^ 1])),
    ]:
        try:
            bad_call()
            raise AssertionError("Tampered chunk should have failed AEAD verification")
        except (CryptoError, ValueError):
            pass

    # 4. MVPK Pack Container
    pk = vectors["pack_container"]
    pack_id = bytes.fromhex(pk["pack_id_hex"])
    pack_env = bytes.fromhex(pk["envelope_hex"])
    assert blake3(pack_env).hexdigest() == pk["envelope_blake3_hex"]
    entries = open_pack(subkeys["k_pack_index"], vault_id, pack_id, pack_env)
    assert len(entries) == 2
    assert entries[0] == (c_id, 0, env)
    assert entries[1] == (bytes.fromhex(pk["thumb_id_hex"]), 1, bytes.fromhex(pk["thumb_hex"]))

    # 5. Ed25519 Snapshot Signature
    sn = vectors["snapshot_signature"]
    vk = VerifyKey(bytes.fromhex(sn["verifying_key_hex"]))
    msg = snapshot_signing_message(
        vault_id=vault_id,
        device_id=bytes.fromhex(sn["device_id_hex"]),
        seq_no=sn["seq_no"],
        hlc_wall_ms=sn["hlc_wall_ms"],
        hlc_logical=sn["hlc_logical"],
        hlc_node_id=int(sn["hlc_node_id_hex"], 16),
        prev_heads=[bytes.fromhex(h) for h in sn["prev_heads_hex"]],
        encrypted_ops=bytes.fromhex(sn["encrypted_ops_hex"]),
    )
    assert msg.hex() == sn["canonical_message_hex"]
    vk.verify(msg, bytes.fromhex(sn["ed25519_signature_hex"]))
    try:
        vk.verify(msg + b"\x00", bytes.fromhex(sn["ed25519_signature_hex"]))
        raise AssertionError("Tampered snapshot message passed signature check")
    except BadSignatureError:
        pass

    # 6. RFC 6238 TOTP check
    tp = vectors["totp_rfc6238"]
    assert tp["digits_8"] == "94287082", f"Unexpected RFC 6238 TOTP: {tp['digits_8']}"
    assert totp_sha1(tp["secret_ascii"].encode(), tp["unix_time"], 30, 6) == tp["digits_6"]

    # 7. P2P SAS symmetry check
    sas = vectors["p2p_sas_v1"]
    assert compute_sas_digits(sas["vault_id_str"], sas["vk_hex_a"], sas["vk_hex_b"]) == sas["sas_digits"]
    assert compute_sas_digits(sas["vault_id_str"], sas["vk_hex_b"], sas["vk_hex_a"]) == sas["sas_digits"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true", help="Regenerate v1_golden_vectors.json")
    args = parser.parse_args()

    if args.generate:
        vectors = build_golden_vectors()
        VECTORS_PATH.parent.mkdir(parents=True, exist_ok=True)
        VECTORS_PATH.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
        print(f"Generated golden vectors at {VECTORS_PATH}")

    loaded = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    verify_vectors(loaded)
    print("ALL MeshVault v1 golden cryptographic & protocol vectors verified OK!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
