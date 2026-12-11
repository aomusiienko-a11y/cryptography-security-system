import time
import json
import base64

import symmetric
import asymmetric


def encrypt(data, public_key):
    start = time.perf_counter()

    # Generate a new AES key for every message.
    aes_key = symmetric.generate_key()

    # Encrypt message using AES-256-GCM.
    encrypted_data = symmetric.encrypt(
        data,
        aes_key,
        mode="GCM"
    )

    # Encrypt AES key using recipient's RSA public key.
    encrypted_key, rsa_time = asymmetric.encrypt(
        aes_key,
        public_key
    )

    elapsed = (
        time.perf_counter() - start
    ) * 1000

    return {
        "version": 1,
        "algorithm": "AES-256-GCM+RSA-OAEP",
        "aes_key_size": 256,
        "rsa_key_size": public_key.key_size,
        "encrypted_key": base64.b64encode(
            encrypted_key
        ).decode("ascii"),
        "encrypted_data": encrypted_data,
        "rsa_time_ms": rsa_time,
        "time_ms": elapsed
    }


def decrypt(package, private_key):
    start = time.perf_counter()

    try:
        if package["version"] != 1:
            raise ValueError("Unsupported package version")

        if package["algorithm"] != "AES-256-GCM+RSA-OAEP":
            raise ValueError("Unsupported algorithm")

        if package["encrypted_data"]["mode"] != "GCM":
            raise ValueError("Invalid encryption mode")

        encrypted_key = base64.b64decode(
            package["encrypted_key"],
            validate=True
        )

        # Recover AES key using RSA private key.
        aes_key, _ = asymmetric.decrypt(
            encrypted_key,
            private_key
        )

        # Recover and authenticate original data.
        plaintext, _ = symmetric.decrypt(
            package["encrypted_data"],
            aes_key
        )

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        return plaintext, elapsed

    except (ValueError, KeyError, TypeError) as error:
        raise ValueError(
            "Hybrid decryption failed: "
            "invalid key or damaged data"
        ) from error


def save_package(package, filename):
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(package, file, indent=2)


def load_package(filename):
    with open(filename, "r", encoding="utf-8") as file:
        return json.load(file)


if __name__ == "__main__":

    private_key, public_key = (
        asymmetric.generate_key_pair(3072)
    )

    message = (
        "Hybrid encryption demonstration. "
        "Secure data transmission using AES and RSA."
    ).encode("utf-8")

    package = encrypt(message, public_key)

    recovered, decryption_time = decrypt(
        package,
        private_key
    )

    assert recovered == message

    print("=" * 45)
    print("HYBRID ENCRYPTION SYSTEM")
    print("=" * 45)

    print("Algorithm:", package["algorithm"])
    print("AES key:", package["aes_key_size"], "bits")
    print("RSA key:", package["rsa_key_size"], "bits")
    print("Original size:", len(message), "bytes")

    print(
        "Encryption time:",
        round(package["time_ms"], 4),
        "ms"
    )

    print(
        "Decryption time:",
        round(decryption_time, 4),
        "ms"
    )

    print("Recovered message:", recovered.decode())
    print("Integrity verification: PASSED")

    # Demonstrate rejection of damaged ciphertext.
    damaged = json.loads(json.dumps(package))

    ciphertext = bytearray(
        base64.b64decode(
            damaged["encrypted_data"]["ciphertext"]
        )
    )

    ciphertext[0] ^= 1

    damaged["encrypted_data"]["ciphertext"] = (
        base64.b64encode(ciphertext).decode("ascii")
    )

    try:
        decrypt(damaged, private_key)

    except ValueError:
        print("Damaged ciphertext: REJECTED")

    else:
        raise AssertionError(
            "Damaged ciphertext was not rejected"
        )
