import os
import json
import base64
import secrets
from pathlib import Path
from datetime import datetime, timezone, timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import symmetric


ROTATION_DAYS = 90
KDF_ITERATIONS = 600000


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(data):
    return base64.b64decode(data, validate=True)


def derive_storage_key(password, salt):
    if not isinstance(password, bytes) or len(password) < 12:
        raise ValueError(
            "Password must contain at least 12 bytes"
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS
    )

    return kdf.derive(password)


def metadata_bytes(record):
    metadata = {
        "version": record["version"],
        "key_id": record["key_id"],
        "created_at": record["created_at"],
        "expires_at": record["expires_at"],
        "algorithm": record["algorithm"]
    }

    return json.dumps(
        metadata,
        sort_keys=True
    ).encode("utf-8")


def create_key(password, directory="keys"):
    directory = Path(directory)

    directory.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True
    )

    key = symmetric.generate_key()
    key_id = secrets.token_hex(16)

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)

    storage_key = derive_storage_key(
        password,
        salt
    )

    created = datetime.now(timezone.utc)

    expires = created + timedelta(
        days=ROTATION_DAYS
    )

    record = {
        "version": 1,
        "key_id": key_id,
        "algorithm": "AES-256",
        "created_at": created.isoformat(),
        "expires_at": expires.isoformat(),
        "salt": encode(salt),
        "nonce": encode(nonce)
    }

    encrypted_key = AESGCM(storage_key).encrypt(
        nonce,
        key,
        metadata_bytes(record)
    )

    record["encrypted_key"] = encode(
        encrypted_key
    )

    filename = directory / f"{key_id}.key"

    fd = os.open(
        filename,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(
        fd,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(record, file, indent=2)

    return filename


def load_key(filename, password,
             for_encryption=False):

    try:
        with open(
            filename,
            "r",
            encoding="utf-8"
        ) as file:
            record = json.load(file)

        if record["version"] != 1:
            raise ValueError("Unsupported key version")

        if record["algorithm"] != "AES-256":
            raise ValueError("Unsupported algorithm")

        salt = decode(record["salt"])
        nonce = decode(record["nonce"])

        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError("Invalid key metadata")

        encrypted_key = decode(
            record["encrypted_key"]
        )

        storage_key = derive_storage_key(
            password,
            salt
        )

        key = AESGCM(storage_key).decrypt(
            nonce,
            encrypted_key,
            metadata_bytes(record)
        )

        if len(key) != 32:
            raise ValueError("Invalid AES key size")

        expires = datetime.fromisoformat(
            record["expires_at"]
        )

        if for_encryption:
            if datetime.now(timezone.utc) >= expires:
                raise ValueError(
                    "Key expired. Rotation required."
                )

        return key, record

    except Exception as error:
        raise ValueError(
            "Cannot load key: invalid password, "
            "damaged file or expired key"
        ) from error


def rotation_required(filename, password):
    _, record = load_key(filename, password)

    expires = datetime.fromisoformat(
        record["expires_at"]
    )

    return datetime.now(timezone.utc) >= expires


def rotate_key(filename, password,
               directory="keys"):

    # Validate the previous key.
    _, old_record = load_key(
        filename,
        password
    )

    # Generate a completely new random key.
    new_filename = create_key(
        password,
        directory
    )

    _, new_record = load_key(
        new_filename,
        password
    )

    return {
        "old_key_id": old_record["key_id"],
        "new_key_id": new_record["key_id"],
        "new_key_file": str(new_filename),
        "rotated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }


if __name__ == "__main__":
    import tempfile

    # Temporary demonstration password.
    password = secrets.token_hex(24).encode()

    with tempfile.TemporaryDirectory() as directory:

        filename = create_key(
            password,
            directory
        )

        key, metadata = load_key(
            filename,
            password,
            for_encryption=True
        )

        print("KEY MANAGEMENT SYSTEM")
        print("Algorithm:", metadata["algorithm"])
        print("Key ID:", metadata["key_id"])
        print("Created:", metadata["created_at"])
        print("Expires:", metadata["expires_at"])
        print("Key size:", len(key) * 8, "bits")
        print("Storage encryption: AES-256-GCM")
        print("Password derivation: PBKDF2-SHA256")
        print("Iterations:", KDF_ITERATIONS)
        print("Rotation period:", ROTATION_DAYS, "days")

        try:
            load_key(
                filename,
                b"incorrect-password"
            )

        except ValueError:
            print("Incorrect password: REJECTED")

        else:
            raise AssertionError(
                "Incorrect password accepted"
            )

        result = rotate_key(
            filename,
            password,
            directory
        )

        new_key, _ = load_key(
            result["new_key_file"],
            password
        )

        assert new_key != key

        print("Key rotation: SUCCESS")
        print("Old key:", result["old_key_id"])
        print("New key:", result["new_key_id"])
        print("All checks: PASSED")
