from __future__ import annotations

import json
import ssl
import socket
import struct
import os
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from datetime import datetime, timezone
import uuid

KEX_OID_MAP = {
    "x25519": "1.3.101.110",
    "x448": "1.3.101.111",
    "p-256": "1.2.840.10045.3.1.7",
    "prime256v1": "1.2.840.10045.3.1.7",
    "secp256r1": "1.2.840.10045.3.1.7",
    "p-384": "1.3.132.0.34",
    "secp384r1": "1.3.132.0.34",
    "p-521": "1.3.132.0.35",
    "secp521r1": "1.3.132.0.35",
    "ecdhe": "1.2.840.10045.2.1",
    "dhe": "1.2.840.113549.1.3.1",
    "ffdhe2048": "1.2.840.113549.1.3.1",
    "ffdhe3072": "1.2.840.113549.1.3.1",
    "ffdhe4096": "1.2.840.113549.1.3.1",
    "rsa": "1.2.840.113549.1.1.1",
    "mlkem512": "2.16.840.1.101.3.4.4.1",
    "ml-kem-512": "2.16.840.1.101.3.4.4.1",
    "secp256r1mlkem512": "2.16.840.1.101.3.4.4.1",
    "x25519_mlkem512": "2.16.840.1.101.3.4.4.1",
    "mlkem768": "2.16.840.1.101.3.4.4.2",
    "ml-kem-768": "2.16.840.1.101.3.4.4.2",
    "x25519mlkem768": "2.16.840.1.101.3.4.4.2",
    "secp256r1mlkem768": "2.16.840.1.101.3.4.4.2",
    "p384_mlkem768": "2.16.840.1.101.3.4.4.2",
    "x448_mlkem768": "2.16.840.1.101.3.4.4.2",
    "mlkem1024": "2.16.840.1.101.3.4.4.3",
    "ml-kem-1024": "2.16.840.1.101.3.4.4.3",
    "secp384r1mlkem1024": "2.16.840.1.101.3.4.4.3",
    "p521_mlkem1024": "2.16.840.1.101.3.4.4.3",
}

ENC_OID_MAP = {
    ("AES-128", "GCM"): "2.16.840.1.101.3.4.1.6",
    ("AES-192", "GCM"): "2.16.840.1.101.3.4.1.26",
    ("AES-256", "GCM"): "2.16.840.1.101.3.4.1.46",
    ("AES-128", "CBC"): "2.16.840.1.101.3.4.1.2",
    ("AES-192", "CBC"): "2.16.840.1.101.3.4.1.22",
    ("AES-256", "CBC"): "2.16.840.1.101.3.4.1.42",
    ("AES-128", "CCM"): "2.16.840.1.101.3.4.1.7",
    ("AES-192", "CCM"): "2.16.840.1.101.3.4.1.27",
    ("AES-256", "CCM"): "2.16.840.1.101.3.4.1.47",
    ("ChaCha20", "Poly1305"): "1.2.840.113549.1.9.16.3.18",
    ("3DES", "CBC"): "1.2.840.113549.3.7",
    ("RC4", "STREAM"): "1.2.840.113549.3.4",
    ("CAMELLIA-128", "CBC"): "1.2.392.200011.61.1.1.1.2",
    ("CAMELLIA-256", "CBC"): "1.2.392.200011.61.1.1.1.4",
    ("CAMELLIA-128", "GCM"): "0.3.4401.5.3.1.9.6",
    ("CAMELLIA-256", "GCM"): "0.3.4401.5.3.1.9.46",
    ("ARIA-128", "GCM"): "1.2.410.200046.1.1.34",
    ("ARIA-256", "GCM"): "1.2.410.200046.1.1.36",
}

SIG_OID_MAP = {
    "sha256withrsaencryption": "1.2.840.113549.1.1.11",
    "sha384withrsaencryption": "1.2.840.113549.1.1.12",
    "sha512withrsaencryption": "1.2.840.113549.1.1.13",
    "sha1withrsaencryption": "1.2.840.113549.1.1.5",
    "rsassapss": "1.2.840.113549.1.1.10",
    "ecdsa-with-sha256": "1.2.840.10045.4.3.2",
    "ecdsa-with-sha384": "1.2.840.10045.4.3.3",
    "ecdsa-with-sha512": "1.2.840.10045.4.3.4",
    "ecdsa-with-sha1": "1.2.840.10045.4.1",
    "ed25519": "1.3.101.112",
    "ed448": "1.3.101.113",
}

HASH_SPEC_MAP = {
    "SHA-256": {
        "name": "Hash: SHA-256",
        "bom_ref": "pkg:generic/crypto/hash/sha-256@latest",
        "oid": "2.16.840.1.101.3.4.2.1",
        "param": "256",
        "classical": 128,
        "quantum": 2,
    },
    "SHA-384": {
        "name": "Hash: SHA-384",
        "bom_ref": "pkg:generic/crypto/hash/sha-384@latest",
        "oid": "2.16.840.1.101.3.4.2.2",
        "param": "384",
        "classical": 192,
        "quantum": 4,
    },
    "SHA-512": {
        "name": "Hash: SHA-512",
        "bom_ref": "pkg:generic/crypto/hash/sha-512@latest",
        "oid": "2.16.840.1.101.3.4.2.3",
        "param": "512",
        "classical": 256,
        "quantum": 5,
    },
    "SHA-1": {
        "name": "Hash: SHA-1",
        "bom_ref": "pkg:generic/crypto/hash/sha-1@latest",
        "oid": "1.3.14.3.2.26",
        "param": "160",
        "classical": 80,
        "quantum": 0,
    },
    "MD5": {
        "name": "Hash: MD5",
        "bom_ref": "pkg:generic/crypto/hash/md5@latest",
        "oid": "1.2.840.113549.2.5",
        "param": "128",
        "classical": 64,
        "quantum": 0,
    },
}


def _parse_cipher_hash(cipher_name: str) -> str | None:
    """Extract digest/PRF hash algorithm name from a TLS cipher suite string."""
    c = (cipher_name or "").upper()
    if "SHA512" in c:
        return "SHA-512"
    if "SHA384" in c:
        return "SHA-384"
    if "SHA256" in c:
        return "SHA-256"
    if "MD5" in c:
        return "MD5"
    if c.endswith("-SHA") or c.endswith("_SHA") or "-SHA-" in c:
        return "SHA-1"
    return None


def _classify_cipher_meta(cipher_name: str, tls_ver: str) -> dict:
    """Classify a TLS cipher suite for Forward Secrecy and cryptographic weakness."""
    c = (cipher_name or "").upper()
    is_fs = (tls_ver == "1.3") or ("ECDHE" in c) or ("DHE" in c)
    reasons: list[str] = []
    if tls_ver in ("1.0", "1.1"):
        reasons.append(f"Deprecated TLS {tls_ver}")
    if "RC4" in c:
        reasons.append("RC4 stream cipher")
    if "3DES" in c or "DES-CBC3" in c:
        reasons.append("3DES (Sweet32)")
    elif "DES" in c:
        reasons.append("Weak DES cipher")
    if "NULL" in c or "EXPORT" in c or "ADH" in c or "AECDH" in c:
        reasons.append("Insecure/unauthenticated cipher")
    if "MD5" in c:
        reasons.append("Broken MD5 MAC")
    if tls_ver != "1.3":
        if "CBC" in c or c.endswith("-SHA") or c.endswith("_SHA"):
            reasons.append("CBC mode / legacy MAC")
        elif c.endswith("-SHA256") or c.endswith("-SHA384"):
            if "GCM" not in c and "POLY1305" not in c and "CCM" not in c:
                reasons.append("CBC mode")
    if not is_fs:
        reasons.append("No Forward Secrecy (Static RSA)")
    return {
        "name": cipher_name,
        "forward_secrecy": is_fs,
        "weak": len(reasons) > 0,
        "weak_reasons": reasons,
        "hash": _parse_cipher_hash(cipher_name),
    }


def _lookup_kex_oid(kex_name: str, is_pqc: bool) -> str | None:
    low = (kex_name or "").strip().lower()
    if low in KEX_OID_MAP:
        return KEX_OID_MAP[low]
    if is_pqc:
        if "1024" in low:
            return "2.16.840.1.101.3.4.4.3"
        if "512" in low:
            return "2.16.840.1.101.3.4.4.1"
        if "768" in low or "mlkem" in low or "kyber" in low:
            return "2.16.840.1.101.3.4.4.2"
    return None


def _kex_security_levels(kex_name: str, is_pqc: bool) -> tuple[int, int, str | None]:
    """Return (classicalSecurityLevel, nistQuantumSecurityLevel, parameterSetIdentifier) per NIST SP 800-57 & FIPS 203."""
    low = (kex_name or "").strip().lower()
    if is_pqc:
        if "1024" in low:
            return (256, 5, "1024")
        if "512" in low:
            return (128, 1, "512")
        return (192, 3, "768")
    if low in ("p-521", "secp521r1"):
        return (256, 0, "521")
    if low == "x448":
        return (224, 0, "448")
    if low in ("p-384", "secp384r1"):
        return (192, 0, "384")
    if low in ("x25519", "p-256", "prime256v1", "secp256r1", "ecdhe"):
        return (128, 0, "256")
    if "4096" in low or "3072" in low:
        return (128, 0, "3072" if "3072" in low else "4096")
    return (112, 0, "2048" if "2048" in low else None)


def _sig_security_levels(sig_alg: str) -> tuple[int, int]:
    """Return (classicalSecurityLevel, nistQuantumSecurityLevel) for a certificate signature algorithm."""
    low = (sig_alg or "").strip().lower()
    if "ml-dsa-87" in low or "mldsa87" in low:
        return (256, 5)
    if "ml-dsa-65" in low or "mldsa65" in low:
        return (192, 3)
    if "ml-dsa-44" in low or "mldsa44" in low:
        return (128, 2)
    if "sha1" in low or "md5" in low:
        return (80, 0)
    if "ed448" in low:
        return (224, 0)
    if "ed25519" in low:
        return (128, 0)
    if "ecdsa" in low:
        if "512" in low:
            return (256, 0)
        if "384" in low:
            return (192, 0)
        return (128, 0)
    if "rsa" in low:
        if "512" in low or "384" in low:
            return (128, 0)
        return (112, 0)
    return (112, 0)


def _pubkey_classical_security_level(algorithm: str, bits: int) -> int:
    """Return NIST SP 800-57 Part 1 Rev 5 classical security strength (bits) for asymmetric public keys."""
    alg = (algorithm or "").upper()
    if alg in ("RSA", "DSA"):
        if bits >= 15360:
            return 256
        if bits >= 7680:
            return 192
        if bits >= 3072:
            return 128
        if bits >= 2048:
            return 112
        return 80
    if alg == "ECDSA":
        if bits >= 512:
            return 256
        if bits >= 384:
            return 192
        if bits >= 256:
            return 128
        return 112
    if alg == "ED25519":
        return 128
    if alg == "ED448":
        return 224
    return 112


def _parse_encryption_spec(cipher_name: str) -> dict:
    """Parse symmetric encryption algorithm, mode, key size, ref, OID, and NIST security levels from a TLS cipher string."""
    c = (cipher_name or "").upper()
    cdx_mode: str | None = None
    if "CHACHA20" in c:
        enc_name, mode, key_bits = "ChaCha20", "Poly1305", "256"
        primitive = "ae"
        classical_lvl, quantum_lvl = 256, 5
        cdx_mode = None
    elif "RC4" in c:
        enc_name, mode, key_bits = "RC4", "STREAM", "128"
        primitive = "stream-cipher"
        classical_lvl, quantum_lvl = 0, 0
        cdx_mode = None
    elif "3DES" in c or "DES-CBC3" in c:
        enc_name, mode, key_bits = "3DES", "CBC", "168"
        primitive = "block-cipher"
        classical_lvl, quantum_lvl = 112, 0
        cdx_mode = "cbc"
    elif "CAMELLIA" in c:
        if "256" in c:
            enc_name, key_bits, classical_lvl, quantum_lvl = "CAMELLIA-256", "256", 256, 5
        else:
            enc_name, key_bits, classical_lvl, quantum_lvl = "CAMELLIA-128", "128", 128, 1
        mode = "GCM" if "GCM" in c else "CBC"
        primitive = "ae" if mode == "GCM" else "block-cipher"
        cdx_mode = mode.lower()
    elif "ARIA" in c:
        if "256" in c:
            enc_name, key_bits, classical_lvl, quantum_lvl = "ARIA-256", "256", 256, 5
        else:
            enc_name, key_bits, classical_lvl, quantum_lvl = "ARIA-128", "128", 128, 1
        mode = "GCM" if "GCM" in c else "CBC"
        primitive = "ae" if mode == "GCM" else "block-cipher"
        cdx_mode = mode.lower()
    else:
        if "AES_256" in c or "AES256" in c:
            enc_name, key_bits = "AES-256", "256"
            classical_lvl, quantum_lvl = 256, 5
        elif "AES_192" in c or "AES192" in c:
            enc_name, key_bits = "AES-192", "192"
            classical_lvl, quantum_lvl = 192, 3
        elif "AES_128" in c or "AES128" in c:
            enc_name, key_bits = "AES-128", "128"
            classical_lvl, quantum_lvl = 128, 1
        else:
            enc_name, key_bits = "AES-128", "128"
            classical_lvl, quantum_lvl = 128, 1
        if "GCM" in c:
            mode = "GCM"
        elif "CCM" in c:
            mode = "CCM"
        elif "CBC" in c or c.endswith("-SHA") or c.endswith("-SHA256") or c.endswith("-SHA384"):
            mode = "CBC"
        else:
            mode = "GCM"
        primitive = "ae" if mode in ("GCM", "CCM") else "block-cipher"
        cdx_mode = mode.lower()
    ref_slug = f"{enc_name.lower()}-{mode.lower()}" if mode != "STREAM" else enc_name.lower()
    display_name = f"{enc_name}-{mode}" if mode != "STREAM" else enc_name
    return {
        "name": f"Encryption: {display_name}",
        "bom_ref": f"pkg:generic/crypto/encryption/{ref_slug}@latest",
        "primitive": primitive,
        "mode": cdx_mode,
        "key_bits": key_bits,
        "classical_level": classical_lvl,
        "quantum_level": quantum_lvl,
        "oid": ENC_OID_MAP.get((enc_name, mode)),
    }


def _extract_x509_cert_info(parsed_cert) -> dict:
    """Extract Level-2 CBOM metadata (subject, issuer, validity, signature OID, public key) from X.509 cert."""
    def _iso_utc(dt) -> str:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    not_before_dt = getattr(parsed_cert, "not_valid_before_utc", None) or parsed_cert.not_valid_before
    not_after_dt = getattr(parsed_cert, "not_valid_after_utc", None) or parsed_cert.not_valid_after
    now_utc = datetime.now(timezone.utc)
    na_cmp = not_after_dt.replace(tzinfo=timezone.utc) if not_after_dt.tzinfo is None else not_after_dt.astimezone(timezone.utc)

    fp_sha256 = None
    try:
        from cryptography.hazmat.primitives import hashes
        fp_sha256 = parsed_cert.fingerprint(hashes.SHA256()).hex()
    except Exception:
        pass

    info = {
        "subjectName": parsed_cert.subject.rfc4514_string(),
        "issuerName": parsed_cert.issuer.rfc4514_string(),
        "notValidBefore": _iso_utc(not_before_dt),
        "notValidAfter": _iso_utc(not_after_dt),
        "expired": now_utc > na_cmp,
        "signatureAlgorithm": parsed_cert.signature_algorithm_oid._name,
        "signatureAlgorithmOid": parsed_cert.signature_algorithm_oid.dotted_string,
        "fingerprintSha256": fp_sha256,
    }

    try:
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
        pub = parsed_cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            bits = int(pub.key_size)
            info["publicKey"] = {
                "algorithm": "RSA",
                "label": f"RSA-{bits}",
                "primitive": "pke",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": None,
                "oid": "1.2.840.113549.1.1.1",
                "cryptoFunctions": ["encrypt", "verify"],
            }
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            bits = int(pub.key_size)
            raw_curve = getattr(pub.curve, "name", "") or f"P-{bits}"
            ec_curve_map = {
                "secp256r1": "secp256r1",
                "prime256v1": "secp256r1",
                "secp384r1": "secp384r1",
                "secp521r1": "secp521r1",
            }
            curve_name = ec_curve_map.get(raw_curve.lower(), raw_curve)
            info["publicKey"] = {
                "algorithm": "ECDSA",
                "label": f"ECDSA-{bits} ({curve_name})",
                "primitive": "signature",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": curve_name,
                "oid": "1.2.840.10045.2.1",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            info["publicKey"] = {
                "algorithm": "Ed25519",
                "label": "Ed25519",
                "primitive": "signature",
                "size": 256,
                "parameterSetIdentifier": "256",
                "curve": "Ed25519",
                "oid": "1.3.101.112",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, ed448.Ed448PublicKey):
            info["publicKey"] = {
                "algorithm": "Ed448",
                "label": "Ed448",
                "primitive": "signature",
                "size": 448,
                "parameterSetIdentifier": "448",
                "curve": "Ed448",
                "oid": "1.3.101.113",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, dsa.DSAPublicKey):
            bits = int(pub.key_size)
            info["publicKey"] = {
                "algorithm": "DSA",
                "label": f"DSA-{bits}",
                "primitive": "signature",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": None,
                "oid": "1.2.840.10040.4.1",
                "cryptoFunctions": ["verify"],
            }
    except Exception:
        pass

    return info


def build_cyclonedx_cbom(
    hostname: str,
    tls_version: str,
    cipher: str,
    cert_info: dict,
    pqc_info: dict,
    port: int = 443,
    tls_versions: dict | None = None,
    scan_depth: str = "deep",
    deep_audit: dict | None = None,
) -> dict:
    """Generate a valid CycloneDX 1.6 CBOM (Level-3 Full TLS Audit) with Cryptography extensions."""
    is_deep = isinstance(deep_audit, dict)
    endpoint_display = f"[{hostname}]:{port}" if (":" in hostname and port != 443) else (f"{hostname}:{port}" if port != 443 else hostname)
    bom_ref_host = f"{hostname}-{port}" if port != 443 else hostname
    bom_ref_target = f"pkg:generic/endpoint/{bom_ref_host}@latest"
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CBOM Generator",
                        "version": "1.0.0"
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": f"HTTPS Endpoint: {endpoint_display}",
                "bom-ref": bom_ref_target
            },
            "properties": [
                {"name": "cbom:scan_depth", "value": "deep" if is_deep else "fast"}
            ]
        },
        "components": [],
        "dependencies": [
            {
                "ref": bom_ref_target,
                "dependsOn": []
            }
        ]
    }
    
    components = cbom["components"]
    dependencies = cbom["dependencies"][0]["dependsOn"]
    added_refs: set[str] = set()

    def _add_component(comp: dict) -> None:
        ref = comp["bom-ref"]
        if ref not in added_refs:
            added_refs.add(ref)
            components.append(comp)
            dependencies.append(ref)

    def _ensure_enc_component(cipher_str: str) -> str:
        spec = _parse_encryption_spec(cipher_str)
        enc_ref = spec["bom_ref"]
        if enc_ref not in added_refs:
            alg_props = {
                "primitive": spec["primitive"],
                "parameterSetIdentifier": spec["key_bits"],
                "classicalSecurityLevel": spec["classical_level"],
                "nistQuantumSecurityLevel": spec["quantum_level"],
                "cryptoFunctions": ["encrypt", "decrypt"],
            }
            if spec.get("mode"):
                alg_props["mode"] = spec["mode"]
            enc_crypto_props = {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
            }
            if spec["oid"]:
                enc_crypto_props["oid"] = spec["oid"]
            _add_component({
                "type": "cryptographic-asset",
                "name": spec["name"],
                "bom-ref": enc_ref,
                "cryptoProperties": enc_crypto_props
            })
        return enc_ref

    def _ensure_hash_component(hash_name: str | None) -> str | None:
        if not hash_name or hash_name not in HASH_SPEC_MAP:
            return None
        spec = HASH_SPEC_MAP[hash_name]
        href = spec["bom_ref"]
        if href not in added_refs:
            _add_component({
                "type": "cryptographic-asset",
                "name": spec["name"],
                "bom-ref": href,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": spec["oid"],
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": spec["param"],
                        "classicalSecurityLevel": spec["classical"],
                        "nistQuantumSecurityLevel": spec["quantum"],
                        "cryptoFunctions": ["digest"],
                    },
                },
            })
        return href

    curve_map = {
        "x25519": "X25519",
        "x448": "X448",
        "p-256": "secp256r1",
        "prime256v1": "secp256r1",
        "secp256r1": "secp256r1",
        "p-384": "secp384r1",
        "secp384r1": "secp384r1",
        "p-521": "secp521r1",
        "secp521r1": "secp521r1",
    }

    def _ensure_kex_component(name: str, is_pqc_flag: bool, extra_props: list[dict] | None = None) -> str:
        slug = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-") or "unknown"
        ref = f"pkg:generic/crypto/kex/{slug}@latest"
        if ref not in added_refs:
            c_lvl, q_lvl, param_id = _kex_security_levels(name, is_pqc_flag)
            ap = {
                "primitive": "kem" if is_pqc_flag else "key-agree",
                "executionEnvironment": "software-plain-ram",
                "classicalSecurityLevel": c_lvl,
                "nistQuantumSecurityLevel": q_lvl,
                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"] if is_pqc_flag else ["keygen", "keyderive"],
            }
            if param_id:
                ap["parameterSetIdentifier"] = param_id
            dc = curve_map.get(name.lower())
            if dc:
                ap["curve"] = dc
            cp = {
                "assetType": "algorithm",
                "algorithmProperties": ap,
            }
            oid = _lookup_kex_oid(name, is_pqc_flag)
            if oid:
                cp["oid"] = oid
            comp = {
                "type": "cryptographic-asset",
                "name": f"Key Exchange: {name}",
                "bom-ref": ref,
                "cryptoProperties": cp,
            }
            if extra_props:
                comp["properties"] = extra_props
            _add_component(comp)
        return ref

    def _ensure_cert_bundle(cinfo: dict, ref_suffix: str = "") -> tuple[str | None, str | None]:
        """Emit Signature Algorithm, Public Key Algorithm, Public Key, and X.509 Certificate components."""
        c_sig_ref = None
        if cinfo and "signatureAlgorithm" in cinfo:
            sig_alg = cinfo["signatureAlgorithm"]
            c_sig_ref = f"pkg:generic/crypto/signature/{sig_alg.lower().replace(' ', '-')}@latest"
            if c_sig_ref not in added_refs:
                sig_c_lvl, sig_q_lvl = _sig_security_levels(sig_alg)
                sig_cp = {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "classicalSecurityLevel": sig_c_lvl,
                        "nistQuantumSecurityLevel": sig_q_lvl,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                }
                sig_oid = cinfo.get("signatureAlgorithmOid") or SIG_OID_MAP.get(sig_alg.strip().lower())
                if sig_oid:
                    sig_cp["oid"] = sig_oid
                _add_component({
                    "type": "cryptographic-asset",
                    "name": f"Certificate Signature: {sig_alg}",
                    "bom-ref": c_sig_ref,
                    "cryptoProperties": sig_cp,
                })

        c_pub_ref = None
        pub_info = cinfo.get("publicKey") if isinstance(cinfo, dict) else None
        host_slug = re.sub(r"[^a-z0-9._-]+", "-", bom_ref_host.lower()).strip("-") or "endpoint"
        sfx = f"-{ref_suffix}" if ref_suffix else ""
        if isinstance(pub_info, dict) and pub_info.get("algorithm"):
            pk_slug = re.sub(r"[^a-z0-9._-]+", "-", str(pub_info.get("label") or pub_info["algorithm"]).lower()).strip("-")
            pubkey_alg_ref = f"pkg:generic/crypto/pubkey-alg/{pk_slug}@latest"
            if pubkey_alg_ref not in added_refs:
                pk_c_lvl = _pubkey_classical_security_level(
                    str(pub_info.get("algorithm") or ""),
                    int(pub_info.get("size") or 0),
                )
                pk_ap = {
                    "primitive": pub_info.get("primitive", "signature"),
                    "classicalSecurityLevel": pk_c_lvl,
                    "nistQuantumSecurityLevel": 0,
                    "cryptoFunctions": pub_info.get("cryptoFunctions", ["verify"]),
                }
                if pub_info.get("parameterSetIdentifier"):
                    pk_ap["parameterSetIdentifier"] = str(pub_info["parameterSetIdentifier"])
                if pub_info.get("curve"):
                    pk_ap["curve"] = pub_info["curve"]
                pk_cp = {
                    "assetType": "algorithm",
                    "algorithmProperties": pk_ap,
                }
                if pub_info.get("oid"):
                    pk_cp["oid"] = pub_info["oid"]
                _add_component({
                    "type": "cryptographic-asset",
                    "name": f"Public Key Algorithm: {pub_info.get('label') or pub_info['algorithm']}",
                    "bom-ref": pubkey_alg_ref,
                    "cryptoProperties": pk_cp,
                })

            c_pub_ref = f"pkg:generic/crypto/key/{host_slug}{sfx}-pubkey@latest"
            rcm_props = {
                "type": "public-key",
                "algorithmRef": pubkey_alg_ref,
                "state": "deactivated" if cinfo.get("expired") else "active",
            }
            if pub_info.get("size"):
                rcm_props["size"] = int(pub_info["size"])
            if cinfo.get("notValidBefore"):
                rcm_props["creationDate"] = cinfo["notValidBefore"]
            if cinfo.get("notValidAfter"):
                rcm_props["expirationDate"] = cinfo["notValidAfter"]
            _add_component({
                "type": "cryptographic-asset",
                "name": f"Public Key: {pub_info.get('label') or pub_info['algorithm']}",
                "bom-ref": c_pub_ref,
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": rcm_props,
                },
            })

        if isinstance(cinfo, dict) and cinfo.get("subjectName") and cinfo.get("issuerName"):
            cert_ref = f"pkg:generic/crypto/certificate/{host_slug}{sfx}@latest"
            cert_props = {
                "subjectName": cinfo["subjectName"],
                "issuerName": cinfo["issuerName"],
                "certificateFormat": "X.509",
                "certificateExtension": "der",
            }
            if cinfo.get("notValidBefore"):
                cert_props["notValidBefore"] = cinfo["notValidBefore"]
            if cinfo.get("notValidAfter"):
                cert_props["notValidAfter"] = cinfo["notValidAfter"]
            if c_sig_ref:
                cert_props["signatureAlgorithmRef"] = c_sig_ref
            if c_pub_ref:
                cert_props["subjectPublicKeyRef"] = c_pub_ref
            cert_comp = {
                "type": "cryptographic-asset",
                "name": f"X.509 Certificate: {cinfo['subjectName']}",
                "bom-ref": cert_ref,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": cert_props,
                },
            }
            extra_cprops = []
            if cinfo.get("chainRole"):
                extra_cprops.append({"name": "x509:chain_role", "value": str(cinfo["chainRole"])})
            if cinfo.get("fingerprintSha256"):
                extra_cprops.append({"name": "x509:sha256", "value": str(cinfo["fingerprintSha256"])})
            if extra_cprops:
                cert_comp["properties"] = extra_cprops
            _add_component(cert_comp)

        return c_sig_ref, c_pub_ref

    # 1. Primary Key Exchange Component (PQC hybrid/ML-KEM or actual Classical group e.g. X25519 / P-256)
    kex_name = "RSA"
    is_pqc = pqc_info.get("pqc_supported", False)
    group_name = (pqc_info.get("group_name") or "").strip()
    has_real_group = bool(group_name and group_name.lower() != "classical")

    if is_pqc:
        kex_name = group_name or "ML-KEM"
    elif has_real_group:
        kex_name = group_name
    elif "ECDHE" in cipher or tls_version in ("TLSv1.3", "TLS 1.3"):
        kex_name = "ECDHE"
    elif "DHE" in cipher:
        kex_name = "DHE"

    kex_ref = _ensure_kex_component(
        kex_name,
        bool(is_pqc),
        extra_props=[
            {"name": "pqc:supported", "value": str(bool(is_pqc)).lower()},
            {"name": "pqc:policy", "value": pqc_info.get("policy", "Classical Only")},
            {"name": "pqc:policy_code", "value": pqc_info.get("policy_code", "none")},
            {"name": "pqc:port", "value": str(port)},
        ],
    )

    # In Deep mode, also emit ALL other supported Named Groups (PQC & Classical)
    classical_kex_ref = None
    if is_deep:
        for grp in deep_audit.get("supported_groups") or []:
            gname = str(grp.get("name") or "").strip()
            if not gname:
                continue
            g_ref = _ensure_kex_component(gname, bool(grp.get("is_pqc")))
            if not grp.get("is_pqc") and classical_kex_ref is None:
                classical_kex_ref = g_ref

    # 2. Primary Encryption & Hash Components
    _ensure_enc_component(cipher)
    if is_deep:
        _ensure_hash_component(_parse_cipher_hash(cipher))

    # 3. Certificate Signature Algorithm, Subject Public Key & X.509 Certificate Assets
    sig_ref, _ = _ensure_cert_bundle(cert_info, ref_suffix="")
    if is_deep:
        seen_fps = set()
        if isinstance(cert_info, dict) and cert_info.get("fingerprintSha256"):
            seen_fps.add(cert_info["fingerprintSha256"])
        for idx_c, extra_cert in enumerate(deep_audit.get("certificates") or [], start=1):
            fp = extra_cert.get("fingerprintSha256")
            if fp and fp in seen_fps:
                continue
            if fp:
                seen_fps.add(fp)
            sfx = (fp[:10] if fp else f"chain-{idx_c}")
            _ensure_cert_bundle(extra_cert, ref_suffix=sfx)

    # 4. TLS Protocol Component(s) — emit all supported TLS versions (1.0 / 1.1 / 1.2 / 1.3) with cipherSuites
    supported_vers = []
    if isinstance(tls_versions, dict):
        for ver in ("1.0", "1.1", "1.2", "1.3"):
            info = tls_versions.get(ver)
            if isinstance(info, dict) and info.get("supported"):
                supported_vers.append((
                    ver,
                    bool(info.get("deprecated", ver in ("1.0", "1.1"))),
                    info.get("cipher") or (cipher if ver == tls_version.replace("TLSv", "").replace("TLS ", "").strip() else None),
                ))
    if not supported_vers:
        clean_ver = tls_version.replace("TLSv", "").replace("TLS ", "").strip() or "1.3"
        supported_vers.append((clean_ver, clean_ver in ("1.0", "1.1"), cipher if cipher != "Unknown" else None))

    deep_ciphers_by_ver = (deep_audit.get("ciphers_by_version") or {}) if is_deep else {}
    rsa_kex_ref = None

    for ver_str, is_dep, ver_cipher in supported_vers:
        tls_ref = f"pkg:generic/protocol/tls@{ver_str.lower().replace(' ', '')}"
        proto_props = {
            "type": "tls",
            "version": ver_str,
        }
        ver_cipher_entries = deep_ciphers_by_ver.get(ver_str) if is_deep else None
        cipher_names_to_emit: list[str] = []
        if isinstance(ver_cipher_entries, list) and ver_cipher_entries:
            for ce in ver_cipher_entries:
                cn = ce.get("name") if isinstance(ce, dict) else str(ce)
                if cn and cn not in cipher_names_to_emit:
                    cipher_names_to_emit.append(cn)
        elif ver_cipher and ver_cipher != "Unknown":
            cipher_names_to_emit.append(ver_cipher)

        suite_objs = []
        weak_in_ver = 0
        for cn in cipher_names_to_emit:
            ver_enc_ref = _ensure_enc_component(cn)
            cs_algs: list[str] = []
            cn_up = cn.upper()
            if ver_str == "1.3":
                cs_algs.append(kex_ref)
            elif "ECDHE" in cn_up or "DHE" in cn_up:
                cs_algs.append(classical_kex_ref or kex_ref)
            else:
                if rsa_kex_ref is None:
                    rsa_kex_ref = _ensure_kex_component("RSA", False)
                cs_algs.append(rsa_kex_ref)
            cs_algs.append(ver_enc_ref)
            if is_deep:
                h_ref = _ensure_hash_component(_parse_cipher_hash(cn))
                if h_ref:
                    cs_algs.append(h_ref)
            if sig_ref and ver_str != "1.3":
                cs_algs.append(sig_ref)
            suite_objs.append({
                "name": cn,
                "algorithms": cs_algs,
            })
            if _classify_cipher_meta(cn, ver_str)["weak"]:
                weak_in_ver += 1

        if suite_objs:
            proto_props["cipherSuites"] = suite_objs

        proto_meta_props = [
            {"name": "tls:deprecated", "value": "true" if is_dep else "false"}
        ]
        if is_deep:
            proto_meta_props.append({"name": "tls:cipher_count", "value": str(len(suite_objs))})
            proto_meta_props.append({"name": "tls:weak_cipher_count", "value": str(weak_in_ver)})

        _add_component({
            "type": "cryptographic-asset",
            "name": f"TLSv{ver_str}" if ver_str[0].isdigit() else ver_str,
            "bom-ref": tls_ref,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": proto_props,
            },
            "properties": proto_meta_props,
        })

    return cbom

import re
import subprocess

HYBRID_PQC_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
    "SecP256r1MLKEM512:x25519_mlkem512:p384_mlkem768:p521_mlkem1024:x448_mlkem768"
)

NATIVE_HYBRID_PQC_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
)

PURE_PQC_GROUPS = "MLKEM768:MLKEM1024:MLKEM512"

PQC_GROUPS = f"{HYBRID_PQC_GROUPS}:{PURE_PQC_GROUPS}"

NATIVE_PQC_GROUPS = f"{NATIVE_HYBRID_PQC_GROUPS}:{PURE_PQC_GROUPS}"

CLASSICAL_GROUPS = "X25519:P-256:P-384:P-521:ffdhe2048"

PQC_KEYWORDS = ("mlkem", "kyber", "frodo", "bike", "hqc", "sntrup")
HYBRID_CLASSICAL_MARKERS = ("x25519", "x448", "secp", "p256", "p384", "p521", "p-256", "p-384", "p-521")


import ipaddress

def _is_ip_literal(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError("Loopback or link-local IP addresses are not permitted.")
        return True
    except ValueError as exc:
        if "Loopback or link-local IP" in str(exc):
            raise
        return False


def _is_pqc_group_name(name: str) -> bool:
    if not name:
        return False
    low = name.lower()
    return any(k in low for k in PQC_KEYWORDS)


def _is_pure_pq_group_name(name: str) -> bool:
    if not _is_pqc_group_name(name):
        return False
    low = name.lower()
    return not any(m in low for m in HYBRID_CLASSICAL_MARKERS)


def _run_openssl_groups(hostname: str, port: int, groups: str, timeout: int = 6) -> dict:
    """Run openssl s_client with specified groups and parse negotiated group and TLS info."""
    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"
    base_args = ["-connect", connect_target]
    if is_ip:
        base_args.append("-noservername")
    else:
        base_args.extend(["-servername", hostname])
    tail_args = ["-groups", groups, "-tlsextdebug"]

    cmd = ["openssl", "s_client", "-provider", "default", "-provider", "oqsprovider", *base_args, *tail_args]
    process = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    out = process.stdout.decode("utf-8", errors="ignore") + process.stderr.decode("utf-8", errors="ignore")
    out_low = out.lower()
    if "unable to load provider" in out_low or ("unknown option" in out_low and "-provider" in out_low):
        fb_groups = groups.replace(PQC_GROUPS, NATIVE_PQC_GROUPS).replace(
            HYBRID_PQC_GROUPS, NATIVE_HYBRID_PQC_GROUPS
        )
        cmd_fb = ["openssl", "s_client", *base_args, "-groups", fb_groups, "-tlsextdebug"]
        process = subprocess.run(cmd_fb, input=b"", capture_output=True, timeout=timeout)
        out = process.stdout.decode("utf-8", errors="ignore") + process.stderr.decode("utf-8", errors="ignore")

    # Detect HelloRetryRequest (HRR) via key share extension length=2 (selected group) followed by full key share
    ks_exts = re.findall(r'TLS server extension "key share" \(id=51\), len=(\d+)', out)
    saw_hrr = len(ks_exts) >= 2 and ks_exts[0] == "2"

    tls_version, cipher = _parse_openssl_proto_cipher(out)

    m_pem = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", out)
    cert_pem = m_pem.group(0) if m_pem else None

    m = re.search(r"Negotiated TLS1\.3 group:\s*([^\s\r\n]+)", out)
    if m:
        group = m.group(1).strip()
        if group and group != "<NULL>":
            return {
                "ok": True,
                "group": group,
                "is_pqc": _is_pqc_group_name(group),
                "saw_hrr": saw_hrr,
                "tls_version": tls_version,
                "cipher": cipher,
                "cert_pem": cert_pem,
            }

    m_temp = re.search(r"(?:Server|Peer) Temp Key:\s*([^\r\n]+)", out)
    if m_temp:
        key_info = m_temp.group(1).strip()
        parts = [p.strip() for p in key_info.split(",") if p.strip()]
        group = parts[1] if len(parts) >= 2 and parts[0].upper() in ("ECDH", "DH") else parts[0]
        return {
            "ok": True,
            "group": group,
            "is_pqc": _is_pqc_group_name(key_info),
            "saw_hrr": saw_hrr,
            "tls_version": tls_version,
            "cipher": cipher,
            "cert_pem": cert_pem,
        }

    return {
        "ok": False,
        "group": None,
        "is_pqc": False,
        "saw_hrr": saw_hrr,
        "tls_version": tls_version,
        "cipher": cipher,
        "cert_pem": cert_pem,
    }


def check_pqc_support(hostname: str, port: int = 443) -> dict:
    """Check if the server supports PQC key exchange and classify its PQC preference/enforcement policy."""
    try:
        # Probe 1: Offer only PQC groups to determine if the server supports PQC at all
        r1 = _run_openssl_groups(hostname, port, PQC_GROUPS, timeout=7)
        if not r1["ok"] or not r1["is_pqc"]:
            # Probe classical groups to identify the exact negotiated classical key exchange (e.g. X25519 / P-256)
            r_cls = _run_openssl_groups(hostname, port, CLASSICAL_GROUPS, timeout=6)
            cls_group = r_cls["group"] if (r_cls.get("ok") and r_cls.get("group")) else "Classical"
            cls_detail = (
                f"Classical key exchange negotiated ({cls_group}); PQC (ML-KEM) not supported"
                if cls_group != "Classical"
                else "Fallback to standard elliptic curve (e.g. X25519 / secp256r1) or PQC not supported"
            )
            return {
                "pqc_supported": False,
                "is_hrr": False,
                "group_name": cls_group,
                "policy": "Classical Only",
                "policy_code": "none",
                "details": cls_detail,
                "tls_version": r_cls.get("tls_version"),
                "cipher": r_cls.get("cipher"),
                "_cert_pem": r_cls.get("cert_pem"),
            }

        pqc_group = r1["group"]

        # Probe 2: Offer Classical groups FIRST (X25519 key share sent initially) and PQC group LAST
        # - If server picks X25519/P-256, server allows classical AND follows Client Preference.
        # - If server forces pqc_group (via HelloRetryRequest), server either prefers PQC or enforces PQC-only.
        r2 = _run_openssl_groups(hostname, port, f"X25519:P-256:P-384:{pqc_group}", timeout=6)
        if r2["ok"] and not r2["is_pqc"]:
            return {
                "pqc_supported": True,
                "is_hrr": False,
                "group_name": pqc_group,
                "policy": "Client-driven",
                "policy_code": "client_preference",
                "details": (
                    f"Server follows client group order — uses classical ({r2['group']}) "
                    f"if offered first, and only uses {pqc_group} when the client prioritizes PQC."
                ),
                "tls_version": r1.get("tls_version"),
                "cipher": r1.get("cipher"),
                "_cert_pem": r1.get("cert_pem"),
            }

        # Probe 3: Offer Classical groups ONLY to distinguish Hybrid-preferred vs Hybrid-only / PQ-only
        r3 = _run_openssl_groups(hostname, port, CLASSICAL_GROUPS, timeout=6)
        if r3["ok"] and r3["group"]:
            return {
                "pqc_supported": True,
                "is_hrr": True,
                "group_name": pqc_group,
                "policy": "Hybrid-preferred",
                "policy_code": "server_preference",
                "details": (
                    f"Server prioritizes {pqc_group} over classical via HelloRetryRequest "
                    f"(Classical fallback: {r3['group']})"
                ),
                "tls_version": r1.get("tls_version"),
                "cipher": r1.get("cipher"),
                "_cert_pem": r1.get("cert_pem"),
            }

        # Probe 4 (only when Classical-only is rejected): distinguish PQ-only (pure ML-KEM) vs Hybrid-only
        if _is_pure_pq_group_name(pqc_group):
            r4 = _run_openssl_groups(hostname, port, HYBRID_PQC_GROUPS, timeout=6)
            if not (r4["ok"] and r4["is_pqc"]):
                return {
                    "pqc_supported": True,
                    "is_hrr": True,
                    "group_name": pqc_group,
                    "policy": "PQ-only",
                    "policy_code": "pq_only",
                    "details": (
                        f"Server strictly enforces pure Post-Quantum key exchange ({pqc_group}) "
                        "and rejects both hybrid and classical-only handshakes"
                    ),
                    "tls_version": r1.get("tls_version"),
                    "cipher": r1.get("cipher"),
                    "_cert_pem": r1.get("cert_pem"),
                }
            return {
                "pqc_supported": True,
                "is_hrr": True,
                "group_name": pqc_group,
                "policy": "Hybrid-only",
                "policy_code": "hybrid_only",
                "details": (
                    f"Server enforces PQC ({pqc_group}, hybrid accepted: {r4['group']}) "
                    "and rejects classical-only key exchange"
                ),
                "tls_version": r1.get("tls_version"),
                "cipher": r1.get("cipher"),
                "_cert_pem": r1.get("cert_pem"),
            }

        return {
            "pqc_supported": True,
            "is_hrr": True,
            "group_name": pqc_group,
            "policy": "Hybrid-only",
            "policy_code": "hybrid_only",
            "details": f"Server strictly enforces Hybrid PQC ({pqc_group}) and rejects classical-only key exchange",
            "tls_version": r1.get("tls_version"),
            "cipher": r1.get("cipher"),
            "_cert_pem": r1.get("cert_pem"),
        }
    except subprocess.TimeoutExpired:
        return {
            "pqc_supported": False,
            "is_hrr": False,
            "group_name": "Classical",
            "policy": "Classical Only",
            "policy_code": "none",
            "error": "Connection timed out",
        }
    except Exception as e:
        return {
            "pqc_supported": False,
            "is_hrr": False,
            "group_name": "Classical",
            "policy": "Classical Only",
            "policy_code": "none",
            "error": str(e),
        }


LEGACY_TLS_CIPHERS = (
    (0xC014, "ECDHE-RSA-AES256-SHA"),
    (0xC013, "ECDHE-RSA-AES128-SHA"),
    (0xC00A, "ECDHE-ECDSA-AES256-SHA"),
    (0xC009, "ECDHE-ECDSA-AES128-SHA"),
    (0x0039, "DHE-RSA-AES256-SHA"),
    (0x0033, "DHE-RSA-AES128-SHA"),
    (0x0035, "AES256-SHA"),
    (0x002F, "AES128-SHA"),
    (0xC012, "ECDHE-RSA-DES-CBC3-SHA"),
    (0xC008, "ECDHE-ECDSA-DES-CBC3-SHA"),
    (0x000A, "DES-CBC3-SHA"),
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
)
LEGACY_TLS_CIPHER_NAMES = dict(LEGACY_TLS_CIPHERS)


def _raw_tls_version_probe(
    hostname: str,
    port: int,
    version_tuple: tuple[int, int],
    timeout: int = 5,
    excluded_ids: set[int] | None = None,
) -> dict:
    """Send a raw TLS 1.0 (3,1) or TLS 1.1 (3,2) ClientHello and verify ServerHello version."""
    is_ip = _is_ip_literal(hostname)
    major, minor = version_tuple
    ver_bytes = bytes([major, minor])

    offered = [
        (cid, cname) for cid, cname in LEGACY_TLS_CIPHERS
        if not excluded_ids or cid not in excluded_ids
    ]
    if not offered:
        return {"supported": False, "cipher": None, "cipher_id": None}

    ciphers_bytes = b"".join(struct.pack("!H", cid) for cid, _ in offered)
    exts = bytearray()
    if not is_ip:
        host_b = hostname.encode("ascii", errors="ignore")
        sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        exts += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # supported_groups (secp256r1, secp384r1, secp521r1)
    groups_data = struct.pack("!HHHH", 6, 0x0017, 0x0018, 0x0019)
    exts += struct.pack("!HH", 0x000A, len(groups_data)) + groups_data
    # ec_point_formats (uncompressed)
    exts += struct.pack("!HHBB", 0x000B, 2, 1, 0)
    # renegotiation_info (empty)
    exts += struct.pack("!HHB", 0xFF01, 1, 0)

    body = (
        ver_bytes
        + os.urandom(32)
        + b"\x00"
        + struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + bytes(exts)
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16" + ver_bytes + struct.pack("!H", len(hs)) + hs

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(record)
            hdr = b""
            while len(hdr) < 5:
                chunk = sock.recv(5 - len(hdr))
                if not chunk:
                    return {"supported": False, "cipher": None, "cipher_id": None}
                hdr += chunk
            content_type, rec_maj, rec_min, rec_len = struct.unpack("!BBBH", hdr)
            if content_type != 0x16 or rec_len < 42 or rec_len > 16384:
                return {"supported": False, "cipher": None, "cipher_id": None}
            payload = b""
            while len(payload) < rec_len:
                chunk = sock.recv(rec_len - len(payload))
                if not chunk:
                    break
                payload += chunk
            if len(payload) < 42 or payload[0] != 0x02:
                return {"supported": False, "cipher": None, "cipher_id": None}
            srv_maj, srv_min = payload[4], payload[5]
            if (srv_maj, srv_min) != version_tuple:
                return {"supported": False, "cipher": None, "cipher_id": None}
            sid_len = payload[38]
            cipher_offset = 39 + sid_len
            cipher_name = None
            cid = None
            if len(payload) >= cipher_offset + 2:
                cid = struct.unpack("!H", payload[cipher_offset:cipher_offset + 2])[0]
                cipher_name = LEGACY_TLS_CIPHER_NAMES.get(cid, f"0x{cid:04X}")
            return {"supported": True, "cipher": cipher_name, "cipher_id": cid}
    except Exception:
        return {"supported": False, "cipher": None, "cipher_id": None}


def _probe_single_tls_version(hostname: str, port: int, ver_label: str, timeout: int = 5) -> dict:
    """Probe whether target accepts a specific TLS protocol version ('1.0', '1.1', '1.2', '1.3')."""
    if ver_label in ("1.0", "1.1"):
        vt = (3, 1) if ver_label == "1.0" else (3, 2)
        raw = _raw_tls_version_probe(hostname, port, vt, timeout=timeout)
        return {"supported": bool(raw.get("supported")), "cipher": raw.get("cipher"), "deprecated": True}

    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"

    flag = "-tls1_2" if ver_label == "1.2" else "-tls1_3"
    expected_proto = ("TLSv1.2",) if ver_label == "1.2" else ("TLSv1.3",)

    cmd = ["openssl", "s_client"]
    if ver_label == "1.3":
        cmd.extend(["-provider", "default", "-provider", "oqsprovider"])
    cmd.extend(["-connect", connect_target])
    if is_ip:
        cmd.append("-noservername")
    else:
        cmd.extend(["-servername", hostname])
    cmd.append(flag)
    if ver_label == "1.3":
        cmd.extend(["-groups", f"{PQC_GROUPS}:{CLASSICAL_GROUPS}"])

    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
        out_low = out.lower()
        if ver_label == "1.3" and ("unable to load provider" in out_low or ("unknown option" in out_low and "-provider" in out_low)):
            cmd_fb = ["openssl", "s_client", "-connect", connect_target]
            if is_ip:
                cmd_fb.append("-noservername")
            else:
                cmd_fb.extend(["-servername", hostname])
            cmd_fb.extend([flag, "-groups", f"{NATIVE_PQC_GROUPS}:{CLASSICAL_GROUPS}"])
            proc = subprocess.run(cmd_fb, input=b"", capture_output=True, timeout=timeout)
            out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
        proto, cipher = _parse_openssl_proto_cipher(out)
        if proto in expected_proto and cipher:
            return {"supported": True, "cipher": cipher, "deprecated": False}
    except Exception:
        pass

    return {"supported": False, "cipher": None, "deprecated": False}


def check_tls_versions(hostname: str, port: int = 443) -> dict:
    """Actively probe TLS 1.0, 1.1, 1.2, and 1.3 in parallel."""
    versions = ("1.0", "1.1", "1.2", "1.3")
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {
            pool.submit(_probe_single_tls_version, hostname, port, v, 5): v
            for v in versions
        }
        for fut, ver in future_map.items():
            try:
                results[ver] = fut.result()
            except Exception:
                results[ver] = {"supported": False, "cipher": None, "deprecated": ver in ("1.0", "1.1")}
    return {v: results.get(v, {"supported": False, "cipher": None, "deprecated": v in ("1.0", "1.1")}) for v in versions}


TLS13_ALL_CIPHERS = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
)

DEEP_PROBE_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "SecP256r1MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
    "x25519_mlkem512",
    "X25519",
    "P-256",
    "P-384",
    "P-521",
    "X448",
    "ffdhe2048",
    "ffdhe3072",
)

_GROUP_CANONICAL_MAP = {
    "prime256v1": "P-256",
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "x25519": "X25519",
    "x448": "X448",
}


def _parse_openssl_proto_cipher(out: str) -> tuple[str | None, str | None]:
    """Parse the actual negotiated TLS protocol & cipher from OpenSSL s_client output.
    Always prefer `Protocol : TLSv...` over `New, TLSv...` because OpenSSL's `New,` line
    reports the cipher suite's minimum RFC version (e.g. TLSv1.0 for CBC-SHA on TLSv1.2!).
    """
    proto = None
    cipher = None
    m_ver = re.search(r"Protocol\s*:\s*(TLSv[^\s\r\n]+)", out)
    if m_ver:
        proto = m_ver.group(1).strip()
    m_cip = re.search(r"Cipher\s*:\s*([^\s\r\n]+)", out)
    if m_cip and m_cip.group(1).strip() not in ("0000", "(NONE)"):
        cipher = m_cip.group(1).strip()

    m_proto = re.search(r"New,\s*(TLSv[^\s,]+),\s*Cipher is\s*([^\s\r\n]+)", out)
    if m_proto:
        if not proto:
            proto = m_proto.group(1).strip()
        if not cipher:
            cipher = m_proto.group(2).strip()

    if cipher in ("0000", "(NONE)"):
        cipher = None
    return proto, cipher


def _enumerate_tls13_ciphers(hostname: str, port: int, timeout: int = 5) -> list[dict]:
    """Probe all 5 IANA TLS 1.3 cipher suites in parallel."""
    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"

    def _probe_suite(suite: str) -> dict | None:
        base_args = ["-connect", connect_target]
        if is_ip:
            base_args.append("-noservername")
        else:
            base_args.extend(["-servername", hostname])
        cmd = [
            "openssl", "s_client",
            "-provider", "default", "-provider", "oqsprovider",
            *base_args,
            "-tls1_3",
            "-ciphersuites", suite,
            "-groups", f"{PQC_GROUPS}:{CLASSICAL_GROUPS}",
        ]
        try:
            proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
            out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
            out_low = out.lower()
            if "unable to load provider" in out_low or ("unknown option" in out_low and "-provider" in out_low):
                cmd_fallback = [
                    "openssl", "s_client",
                    *base_args,
                    "-tls1_3",
                    "-ciphersuites", suite,
                ]
                proc = subprocess.run(cmd_fallback, input=b"", capture_output=True, timeout=timeout)
                out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
            proto, cipher = _parse_openssl_proto_cipher(out)
            if proto == "TLSv1.3" and cipher:
                meta = _classify_cipher_meta(cipher, "1.3")
                return {
                    "name": cipher,
                    "version": "1.3",
                    "forward_secrecy": meta["forward_secrecy"],
                    "weak": meta["weak"],
                    "weak_reasons": meta["weak_reasons"],
                    "hash": meta["hash"],
                }
        except Exception:
            pass
        return None

    found: list[dict] = []
    seen: set[str] = set()
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(_probe_suite, s) for s in TLS13_ALL_CIPHERS]
        for fut in futs:
            try:
                res = fut.result()
                if res and res["name"] not in seen:
                    seen.add(res["name"])
                    found.append(res)
            except Exception:
                pass
    return found


def _enumerate_tls12_ciphers(hostname: str, port: int, max_iter: int = 35, timeout: int = 4) -> list[dict]:
    """Iteratively exclude each negotiated TLS 1.2 cipher to discover all server-accepted suites in preference order."""
    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"
    base_args = ["-connect", connect_target]
    if is_ip:
        base_args.append("-noservername")
    else:
        base_args.extend(["-servername", hostname])

    found: list[dict] = []
    excluded: list[str] = []
    base_spec = "ALL:3DES:@SECLEVEL=0"

    for attempt in range(max_iter):
        cipher_spec = base_spec + "".join(f":!{c}" for c in excluded)
        cmd = ["openssl", "s_client", *base_args, "-tls1_2", "-cipher", cipher_spec]
        try:
            proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
            out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
            if attempt == 0 and "@SECLEVEL=0" in base_spec and (
                "no cipher match" in out.lower() or "invalid" in out.lower() or "error setting cipher" in out.lower()
            ):
                base_spec = "ALL"
                cmd = ["openssl", "s_client", *base_args, "-tls1_2", "-cipher", base_spec]
                proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
                out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")

            proto, cipher = _parse_openssl_proto_cipher(out)
            if proto != "TLSv1.2" or not cipher or cipher in excluded:
                break
            excluded.append(cipher)
            meta = _classify_cipher_meta(cipher, "1.2")
            found.append({
                "name": cipher,
                "version": "1.2",
                "forward_secrecy": meta["forward_secrecy"],
                "weak": meta["weak"],
                "weak_reasons": meta["weak_reasons"],
                "hash": meta["hash"],
            })
        except Exception:
            break
    return found


def _enumerate_legacy_tls_ciphers(hostname: str, port: int, ver_label: str, timeout: int = 3) -> list[dict]:
    """Enumerate all accepted TLS 1.0 or TLS 1.1 cipher suites using raw ClientHello exclusion."""
    vt = (3, 1) if ver_label == "1.0" else (3, 2)
    found: list[dict] = []
    excluded_ids: set[int] = set()
    for _ in range(len(LEGACY_TLS_CIPHERS)):
        res = _raw_tls_version_probe(hostname, port, vt, timeout=timeout, excluded_ids=excluded_ids)
        if not res.get("supported") or not res.get("cipher") or res.get("cipher_id") is None:
            break
        cid = int(res["cipher_id"])
        if cid in excluded_ids:
            break
        excluded_ids.add(cid)
        cname = str(res["cipher"])
        meta = _classify_cipher_meta(cname, ver_label)
        found.append({
            "name": cname,
            "version": ver_label,
            "forward_secrecy": meta["forward_secrecy"],
            "weak": meta["weak"],
            "weak_reasons": meta["weak_reasons"],
            "hash": meta["hash"],
        })
    return found


def _enumerate_supported_groups(hostname: str, port: int, timeout: int = 4) -> list[dict]:
    """Probe all 15 PQC + Classical Named Groups in parallel."""
    def _probe_group(grp: str) -> dict | None:
        try:
            res = _run_openssl_groups(hostname, port, grp, timeout=timeout)
            if res.get("ok") and res.get("group"):
                reported = str(res["group"]).strip()
                canon = _GROUP_CANONICAL_MAP.get(reported.lower(), reported)
                return {
                    "name": canon,
                    "is_pqc": bool(res.get("is_pqc") or _is_pqc_group_name(canon)),
                    "tls_version": res.get("tls_version"),
                }
        except Exception:
            pass
        return None

    supported: list[dict] = []
    seen_low: set[str] = set()
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_probe_group, g) for g in DEEP_PROBE_GROUPS]
        for fut in futs:
            try:
                item = fut.result()
                if item:
                    key = item["name"].lower()
                    if key not in seen_low:
                        seen_low.add(key)
                        supported.append(item)
            except Exception:
                pass
    return supported


def _enumerate_certificate_chains(hostname: str, port: int, timeout: int = 6) -> tuple[list[dict], bool, list[str]]:
    """Fetch full X.509 certificate chains across default, ECDSA, and RSA sigalgs to detect dual-cert setups."""
    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"
    base_args = ["-connect", connect_target]
    if is_ip:
        base_args.append("-noservername")
    else:
        base_args.extend(["-servername", hostname])

    probes = [
        ("default", ["-provider", "default", "-provider", "oqsprovider", *base_args, "-showcerts", "-groups", f"{PQC_GROUPS}:{CLASSICAL_GROUPS}"]),
        ("ecdsa", [*base_args, "-showcerts", "-sigalgs", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512"]),
        ("rsa", [*base_args, "-showcerts", "-sigalgs", "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha256:rsa_pkcs1_sha384"]),
    ]

    def _run_chain_probe(tag: str, extra_args: list[str]) -> list[dict]:
        cmd = ["openssl", "s_client", *extra_args]
        try:
            proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
            out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
            out_low = out.lower()
            if tag == "default" and ("unable to load provider" in out_low or ("unknown option" in out_low and "-provider" in out_low)):
                cmd_fb = ["openssl", "s_client", *base_args, "-showcerts"]
                proc = subprocess.run(cmd_fb, input=b"", capture_output=True, timeout=timeout)
                out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
            pems = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", out)
            if not pems:
                return []
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            chain_certs: list[dict] = []
            for idx, pem in enumerate(pems):
                try:
                    parsed = x509.load_pem_x509_certificate(pem.encode("ascii", errors="ignore"), default_backend())
                    cinfo = _extract_x509_cert_info(parsed)
                    if idx == 0:
                        role = "leaf"
                    elif cinfo.get("subjectName") and cinfo.get("subjectName") == cinfo.get("issuerName"):
                        role = "root"
                    else:
                        role = "intermediate"
                    cinfo["chainRole"] = role
                    cinfo["chainSource"] = tag
                    chain_certs.append(cinfo)
                except Exception:
                    continue
            return chain_certs
        except Exception:
            return []

    all_certs: list[dict] = []
    seen_fps: set[str] = set()
    leaf_key_types: set[str] = set()

    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_run_chain_probe, tag, args) for tag, args in probes]
        for fut in futs:
            try:
                for cinfo in fut.result():
                    fp = cinfo.get("fingerprintSha256")
                    dedup_key = fp or f"{cinfo.get('subjectName')}|{cinfo.get('issuerName')}|{cinfo.get('notValidAfter')}"
                    if dedup_key in seen_fps:
                        continue
                    seen_fps.add(dedup_key)
                    all_certs.append(cinfo)
                    if cinfo.get("chainRole") == "leaf":
                        pk_alg = (cinfo.get("publicKey") or {}).get("algorithm")
                        if pk_alg:
                            leaf_key_types.add(str(pk_alg).upper())
            except Exception:
                pass

    dual_cert = ("ECDSA" in leaf_key_types and "RSA" in leaf_key_types) or len(leaf_key_types) >= 2
    return all_certs, dual_cert, sorted(leaf_key_types)


def run_deep_tls_audit(hostname: str, port: int, tls_versions: dict) -> dict:
    """Run SSL Labs-grade Deep TLS Audit: all ciphers per TLS version, all supported Named Groups, and full cert chains."""
    t0 = time.monotonic()
    ciphers_by_version: dict[str, list[dict]] = {}
    supported_groups: list[dict] = []
    certificates: list[dict] = []
    dual_cert = False
    leaf_key_types: list[str] = []

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_groups = pool.submit(_enumerate_supported_groups, hostname, port)
        f_certs = pool.submit(_enumerate_certificate_chains, hostname, port)
        f_tls13 = pool.submit(_enumerate_tls13_ciphers, hostname, port) if tls_versions.get("1.3", {}).get("supported") else None
        f_tls12 = pool.submit(_enumerate_tls12_ciphers, hostname, port) if tls_versions.get("1.2", {}).get("supported") else None
        f_tls11 = pool.submit(_enumerate_legacy_tls_ciphers, hostname, port, "1.1") if tls_versions.get("1.1", {}).get("supported") else None
        f_tls10 = pool.submit(_enumerate_legacy_tls_ciphers, hostname, port, "1.0") if tls_versions.get("1.0", {}).get("supported") else None

        try:
            supported_groups = f_groups.result()
        except Exception:
            supported_groups = []
        try:
            certificates, dual_cert, leaf_key_types = f_certs.result()
        except Exception:
            certificates, dual_cert, leaf_key_types = [], False, []

        for ver, fut in (("1.3", f_tls13), ("1.2", f_tls12), ("1.1", f_tls11), ("1.0", f_tls10)):
            if fut is not None:
                try:
                    ciphers_by_version[ver] = fut.result()
                except Exception:
                    ciphers_by_version[ver] = []

    unique_cipher_names: set[str] = set()
    weak_cipher_names: list[str] = []
    seen_weak: set[str] = set()
    total_ciphers = 0
    for ver in ("1.3", "1.2", "1.1", "1.0"):
        entries = ciphers_by_version.get(ver) or []
        total_ciphers += len(entries)
        for ce in entries:
            cname = ce.get("name")
            if cname:
                unique_cipher_names.add(cname)
                if ce.get("weak") and cname not in seen_weak:
                    seen_weak.add(cname)
                    weak_cipher_names.append(cname)

    duration_sec = round(time.monotonic() - t0, 2)
    return {
        "duration_sec": duration_sec,
        "ciphers_by_version": ciphers_by_version,
        "total_ciphers": total_ciphers,
        "unique_ciphers": len(unique_cipher_names),
        "weak_ciphers": len(weak_cipher_names),
        "weak_cipher_names": weak_cipher_names,
        "supported_groups": supported_groups,
        "certificates": certificates,
        "cert_count": len(certificates),
        "dual_cert": dual_cert,
        "leaf_key_types": leaf_key_types,
    }


def generate_cbom(uri: str, scan_depth: str = "deep") -> dict:
    """Main entrypoint to generate a full Level-3 CycloneDX v1.6 CBOM for a given URI."""
    depth = "deep"
    if "://" not in uri:
        uri = "https://" + uri.strip()
    parsed = urlparse(uri)
    hostname = parsed.hostname
    port = parsed.port or 443
    
    if not hostname:
        raise ValueError("Invalid URI")
    is_ip = _is_ip_literal(hostname)
        
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    
    tls_version = "Unknown"
    cipher = "Unknown"
    cert_info = {}
    conn_error = None
    
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=None if is_ip else hostname) as ssock:
                tls_version = ssock.version()
                cipher = ssock.cipher()[0]
                cert = ssock.getpeercert(binary_form=True)
                try:
                    from cryptography import x509
                    from cryptography.hazmat.backends import default_backend
                    parsed_cert = x509.load_der_x509_certificate(cert, default_backend())
                    cert_info = _extract_x509_cert_info(parsed_cert)
                except ImportError:
                    cert_info["signatureAlgorithm"] = "sha256WithRSAEncryption"
                    cert_info["signatureAlgorithmOid"] = "1.2.840.113549.1.1.11"
    except Exception as e:
        conn_error = e
        
    pqc_info = check_pqc_support(hostname, port)
    fallback_pem = pqc_info.pop("_cert_pem", None)
    if not cert_info.get("subjectName") and fallback_pem:
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            parsed_cert = x509.load_pem_x509_certificate(fallback_pem.encode("ascii", errors="ignore"), default_backend())
            cert_info = _extract_x509_cert_info(parsed_cert)
        except Exception:
            pass

    tls_versions = check_tls_versions(hostname, port)
    if pqc_info.get("pqc_supported") and not tls_versions.get("1.3", {}).get("supported"):
        tls_versions["1.3"] = {
            "supported": True,
            "cipher": pqc_info.get("cipher") or "TLS_AES_256_GCM_SHA384",
            "deprecated": False,
        }
    supported_tls_versions = [v for v in ("1.0", "1.1", "1.2", "1.3") if tls_versions.get(v, {}).get("supported")]
    has_deprecated_tls = any(v in ("1.0", "1.1") for v in supported_tls_versions)

    if conn_error is not None:
        if pqc_info.get("pqc_supported"):
            tls_version = pqc_info.get("tls_version") or "TLSv1.3"
            cipher = pqc_info.get("cipher") or "TLS_AES_256_GCM_SHA384"
        elif supported_tls_versions:
            highest = supported_tls_versions[-1]
            tls_version = f"TLSv{highest}"
            cipher = tls_versions[highest].get("cipher") or "Unknown"
        else:
            raise RuntimeError(f"Connection failed: {conn_error}")

    deep_audit = None
    if depth == "deep":
        deep_audit = run_deep_tls_audit(hostname, port, tls_versions)
        if not cert_info.get("subjectName") and deep_audit.get("certificates"):
            cert_info = deep_audit["certificates"][0]

    endpoint_label = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and port != 443) else (f"{hostname}:{port}" if port != 443 else hostname)
    cbom = build_cyclonedx_cbom(
        hostname,
        tls_version,
        cipher,
        cert_info,
        pqc_info,
        port=port,
        tls_versions=tls_versions,
        scan_depth=depth,
        deep_audit=deep_audit,
    )
    
    result = {
        "hostname": endpoint_label,
        "host": hostname,
        "port": port,
        "scan_depth": depth,
        "tls_version": tls_version,
        "tls_versions": tls_versions,
        "supported_tls_versions": supported_tls_versions,
        "has_deprecated_tls": has_deprecated_tls,
        "cipher": cipher,
        "pqc": pqc_info,
        "cbom": cbom,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    if deep_audit is not None:
        result["deep_audit"] = deep_audit
    return result