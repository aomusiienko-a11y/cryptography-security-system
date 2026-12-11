import os
import time
import base64
import secrets
import json

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag, InvalidSignature


def generate_key():
    """Generate a cryptographically secure 256-bit key."""
    return secrets.token_bytes(32)


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(data):
    return base64.b64decode(data, validate=True)


def derive_keys(key, salt, mode):
    if len(key) != 32:
        raise ValueError("AES key must contain 32 bytes")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=("crypto-v1-" + mode).encode()
    ).derive(key)


def encrypt(data, key, mode="GCM"):
    start = time.perf_counter()

    if not isinstance(data, bytes):
        raise ValueError("Input must be bytes")

    mode = mode.upper()

    if mode not in ("GCM", "CBC"):
        raise ValueError("Unsupported AES mode")

    salt = os.urandom(16)
    material = derive_keys(key, salt, mode)

    encryption_key = material[:32]
    authentication_key = material[32:]

    if mode == "GCM":
        nonce = os.urandom(12)

        ciphertext = AESGCM(encryption_key).encrypt(
            nonce,
            data,
            b"crypto-v1-GCM"
        )

        result = {
            "mode": "GCM",
            "salt": encode(salt),
            "nonce": encode(nonce),
            "ciphertext": encode(ciphertext)
        }

    else:
        iv = os.urandom(16)

        padder = padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()

        cipher = Cipher(
            algorithms.AES(encryption_key),
            modes.CBC(iv)
        )

        encryptor = cipher.encryptor()

        ciphertext = (
            encryptor.update(padded)
            + encryptor.finalize()
        )

        mac = hmac.HMAC(
            authentication_key,
            hashes.SHA256()
        )

        mac.update(
            b"crypto-v1-CBC" + salt + iv + ciphertext
        )

        tag = mac.finalize()

        result = {
            "mode": "CBC",
            "salt": encode(salt),
            "iv": encode(iv),
            "ciphertext": encode(ciphertext),
            "hmac": encode(tag)
        }

    result["key_size"] = 256
    result["time_ms"] = (
        time.perf_counter() - start
    ) * 1000

    return result


def decrypt(package, key):
    start = time.perf_counter()

    try:
        mode = package["mode"]

        if mode not in ("GCM", "CBC"):
            raise ValueError("Unsupported AES mode")

        salt = decode(package["salt"])
        ciphertext = decode(package["ciphertext"])

        if len(salt) != 16:
            raise ValueError("Invalid salt")

        material = derive_keys(key, salt, mode)

        encryption_key = material[:32]
        authentication_key = material[32:]

        if mode == "GCM":
            nonce = decode(package["nonce"])

            if len(nonce) != 12:
                raise ValueError("Invalid nonce")

            plaintext = AESGCM(encryption_key).decrypt(
                nonce,
                ciphertext,
                b"crypto-v1-GCM"
            )

        else:
            iv = decode(package["iv"])
            tag = decode(package["hmac"])

            if len(iv) != 16:
                raise ValueError("Invalid IV")

            mac = hmac.HMAC(
                authentication_key,
                hashes.SHA256()
            )

            mac.update(
                b"crypto-v1-CBC" + salt + iv + ciphertext
            )

            # Verify integrity before decryption.
            mac.verify(tag)

            cipher = Cipher(
                algorithms.AES(encryption_key),
                modes.CBC(iv)
            )

            decryptor = cipher.decryptor()

            padded = (
                decryptor.update(ciphertext)
                + decryptor.finalize()
            )

            unpadder = padding.PKCS7(128).unpadder()

            plaintext = (
                unpadder.update(padded)
                + unpadder.finalize()
            )

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        return plaintext, elapsed

    except (
        InvalidTag,
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError
    ) as error:
        raise ValueError(
            "Decryption failed: invalid key or damaged data"
        ) from error


def save_encrypted(package, filename):
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(package, file, indent=2)


def load_encrypted(filename):
    with open(filename, "r", encoding="utf-8") as file:
        return json.load(file)


if __name__ == "__main__":
    key = generate_key()
    message = "Cryptography Security System".encode()

    for mode in ("GCM", "CBC"):
        encrypted = encrypt(message, key, mode)
        decrypted, elapsed = decrypt(encrypted, key)

        assert decrypted == message

        print("Algorithm: AES-256-" + mode)
        print("Key size: 256 bits")
        print("Encryption:", encrypted["time_ms"], "ms")
        print("Decryption:", elapsed, "ms")
        print("Integrity verification: PASSED")
        print("Recovered:", decrypted.decode())
        print("-" * 40)
