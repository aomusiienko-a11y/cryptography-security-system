import json
import time
from pathlib import Path
from getpass import getpass

import symmetric
import asymmetric
import hybrid
import key_manager

from audit_logger import log_event


MAX_FILE_SIZE = 10 * 1024 * 1024


def read_data():
    print("1. Enter text")
    print("2. Load file")

    choice = input("Select input: ").strip()

    if choice == "1":
        return input("Enter text: ").encode("utf-8")

    if choice == "2":
        path = Path(input("File path: ").strip())

        if path.stat().st_size > MAX_FILE_SIZE:
            raise ValueError("Maximum file size is 10 MB")

        return path.read_bytes()

    raise ValueError("Invalid input option")


def password_input():
    return getpass("Password: ").encode("utf-8")


def write_file(data, path):
    with open(path, "xb") as file:
        file.write(data)

    print("Saved:", path)


def save_json(package):
    filename = input("Output JSON file: ").strip()

    write_file(
        json.dumps(
            package,
            indent=2
        ).encode("utf-8"),
        filename
    )


def load_json():
    filename = input("Encrypted JSON file: ").strip()
    path = Path(filename)

    if path.stat().st_size > 20 * 1024 * 1024:
        raise ValueError("Encrypted file is too large")

    return json.loads(
        path.read_text(encoding="utf-8")
    )


def show_result(operation, algorithm,
                key_size, elapsed):

    print("\nOPERATION COMPLETED")
    print("Operation:", operation)
    print("Algorithm:", algorithm)
    print("Key size:", key_size, "bits")
    print("Time:", round(elapsed, 4), "ms")

    log_event(
        operation,
        algorithm,
        "SUCCESS",
        key_size,
        elapsed
    )


def create_aes_key():
    filename = key_manager.create_key(
        password_input()
    )

    print("Encrypted key saved:", filename)

    log_event(
        "KEY_GENERATION",
        "AES-256",
        "SUCCESS",
        256
    )


def rotate_aes_key():
    filename = input("Current key file: ").strip()

    result = key_manager.rotate_key(
        filename,
        password_input()
    )

    print("New key file:", result["new_key_file"])
    print("Old key retained for decryption")

    log_event(
        "KEY_ROTATION",
        "AES-256",
        "SUCCESS",
        256
    )


def symmetric_encrypt():
    mode = input("AES mode (GCM/CBC): ").strip().upper()

    if mode not in ("GCM", "CBC"):
        raise ValueError("Invalid AES mode")

    data = read_data()

    filename = input("AES key file: ").strip()

    key, metadata = key_manager.load_key(
        filename,
        password_input(),
        for_encryption=True
    )

    package = symmetric.encrypt(
        data,
        key,
        mode
    )

    package["key_id"] = metadata["key_id"]

    save_json(package)

    show_result(
        "ENCRYPT",
        "AES-256-" + mode,
        256,
        package["time_ms"]
    )


def symmetric_decrypt():
    package = load_json()

    filename = input("AES key file: ").strip()

    key, metadata = key_manager.load_key(
        filename,
        password_input()
    )

    if package.get("key_id") != metadata["key_id"]:
        raise ValueError("Incorrect key identifier")

    data, elapsed = symmetric.decrypt(
        package,
        key
    )

    output = input("Output file: ").strip()

    write_file(data, output)

    show_result(
        "DECRYPT",
        "AES-256-" + package["mode"],
        256,
        elapsed
    )


def create_rsa_keys():
    key_size = int(
        input("RSA key size (2048/3072/4096): ")
    )

    password = password_input()

    directory = input(
        "Key directory [keys/rsa]: "
    ).strip() or "keys/rsa"

    private_key, public_key = (
        asymmetric.generate_key_pair(key_size)
    )

    private_path, public_path = asymmetric.save_keys(
        private_key,
        public_key,
        password,
        directory
    )

    print("Private key:", private_path)
    print("Public key:", public_path)

    log_event(
        "KEY_GENERATION",
        "RSA",
        "SUCCESS",
        key_size
    )


def rsa_encrypt():
    data = read_data()

    public_key = asymmetric.load_public_key(
        input("Public PEM file: ").strip()
    )

    encrypted, elapsed = asymmetric.encrypt(
        data,
        public_key
    )

    write_file(
        encrypted,
        input("Output file: ").strip()
    )

    show_result(
        "ENCRYPT",
        "RSA-OAEP",
        public_key.key_size,
        elapsed
    )


def rsa_decrypt():
    filename = input("Encrypted file: ").strip()

    private_key = asymmetric.load_private_key(
        input("Private PEM file: ").strip(),
        password_input()
    )

    path = Path(filename)

    if path.stat().st_size != private_key.key_size // 8:
        raise ValueError("Invalid RSA ciphertext size")

    data, elapsed = asymmetric.decrypt(
        path.read_bytes(),
        private_key
    )

    write_file(
        data,
        input("Output file: ").strip()
    )

    show_result(
        "DECRYPT",
        "RSA-OAEP",
        private_key.key_size,
        elapsed
    )


def hybrid_encrypt():
    data = read_data()

    public_key = asymmetric.load_public_key(
        input("Recipient public PEM: ").strip()
    )

    package = hybrid.encrypt(
        data,
        public_key
    )

    save_json(package)

    print("AES key size: 256 bits")

    show_result(
        "ENCRYPT",
        "AES-256-GCM+RSA-OAEP",
        public_key.key_size,
        package["time_ms"]
    )


def hybrid_decrypt():
    package = load_json()

    private_key = asymmetric.load_private_key(
        input("Private PEM file: ").strip(),
        password_input()
    )

    data, elapsed = hybrid.decrypt(
        package,
        private_key
    )

    write_file(
        data,
        input("Output file: ").strip()
    )

    print("AES key size: 256 bits")

    show_result(
        "DECRYPT",
        "AES-256-GCM+RSA-OAEP",
        private_key.key_size,
        elapsed
    )


def sign_message():
    data = read_data()

    private_key = asymmetric.load_private_key(
        input("Private PEM file: ").strip(),
        password_input()
    )

    start = time.perf_counter()

    signature = asymmetric.sign(
        data,
        private_key
    )

    elapsed = (
        time.perf_counter() - start
    ) * 1000

    write_file(
        signature,
        input("Signature file: ").strip()
    )

    show_result(
        "SIGN",
        "RSA-PSS",
        private_key.key_size,
        elapsed
    )


def verify_signature():
    data = read_data()

    public_key = asymmetric.load_public_key(
        input("Public PEM file: ").strip()
    )

    signature_path = Path(
        input("Signature file: ").strip()
    )

    if signature_path.stat().st_size != public_key.key_size // 8:
        raise ValueError("Invalid signature size")

    signature = signature_path.read_bytes()

    start = time.perf_counter()

    valid = asymmetric.verify(
        data,
        signature,
        public_key
    )

    elapsed = (
        time.perf_counter() - start
    ) * 1000

    if valid:
        print("Signature: VALID")
    else:
        print("Signature: INVALID")

    print("Verification time:", round(elapsed, 4), "ms")

    log_event(
        "VERIFY",
        "RSA-PSS",
        "SUCCESS" if valid else "FAILED",
        public_key.key_size,
        elapsed
    )


def main():
    operations = {
        "1": ("KEY_GENERATION", "AES", create_aes_key),
        "2": ("KEY_ROTATION", "AES", rotate_aes_key),
        "3": ("ENCRYPT", "AES", symmetric_encrypt),
        "4": ("DECRYPT", "AES", symmetric_decrypt),
        "5": ("KEY_GENERATION", "RSA", create_rsa_keys),
        "6": ("ENCRYPT", "RSA", rsa_encrypt),
        "7": ("DECRYPT", "RSA", rsa_decrypt),
        "8": ("ENCRYPT", "HYBRID", hybrid_encrypt),
        "9": ("DECRYPT", "HYBRID", hybrid_decrypt),
        "10": ("SIGN", "RSA-PSS", sign_message),
        "11": ("VERIFY", "RSA-PSS", verify_signature)
    }

    while True:
        print("\n" + "=" * 48)
        print("CRYPTOGRAPHY SECURITY SYSTEM")
        print("=" * 48)
        print("1. Generate AES key")
        print("2. Rotate AES key")
        print("3. AES encryption")
        print("4. AES decryption")
        print("5. Generate RSA keys")
        print("6. RSA encryption")
        print("7. RSA decryption")
        print("8. Hybrid encryption")
        print("9. Hybrid decryption")
        print("10. Create digital signature")
        print("11. Verify digital signature")
        print("0. Exit")

        try:
            choice = input("Select operation: ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if choice == "0":
            print("Application closed")
            break

        if choice not in operations:
            print("Invalid menu option")
            continue

        operation, algorithm, function = operations[choice]

        try:
            function()

        except (KeyboardInterrupt, EOFError):
            print("\nOperation cancelled")
            log_event(operation, algorithm, "CANCELLED")

        except Exception as error:
            print("Operation failed:", type(error).__name__)

            log_event(
                operation,
                algorithm,
                "FAILED"
            )


if __name__ == "__main__":
    main()
