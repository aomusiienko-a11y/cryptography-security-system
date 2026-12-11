import os
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


def generate_key_pair(key_size=3072):
    if key_size not in (2048, 3072, 4096):
        raise ValueError("Unsupported RSA key size")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size
    )

    return private_key, private_key.public_key()


def save_keys(private_key, public_key, password,
              directory="keys"):

    if not isinstance(password, bytes) or len(password) < 12:
        raise ValueError(
            "Password must contain at least 12 bytes"
        )

    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password
        )
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    private_path = directory / "private.pem"
    public_path = directory / "public.pem"

    fd = os.open(
        private_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(fd, "wb") as file:
        file.write(private_pem)

    with open(public_path, "xb") as file:
        file.write(public_pem)

    return private_path, public_path


def load_private_key(filename, password):
    try:
        with open(filename, "rb") as file:
            key = serialization.load_pem_private_key(
                file.read(),
                password=password
            )

        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("Not an RSA private key")

        return key

    except (ValueError, TypeError, OSError) as error:
        raise ValueError(
            "Invalid private key or incorrect password"
        ) from error


def load_public_key(filename):
    try:
        with open(filename, "rb") as file:
            key = serialization.load_pem_public_key(
                file.read()
            )

        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("Not an RSA public key")

        return key

    except (ValueError, TypeError, OSError) as error:
        raise ValueError(
            "Invalid public key format"
        ) from error


def oaep_padding():
    return padding.OAEP(
        mgf=padding.MGF1(
            algorithm=hashes.SHA256()
        ),
        algorithm=hashes.SHA256(),
        label=None
    )


def encrypt(data, public_key):
    start = time.perf_counter()

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Invalid RSA public key")

    if not isinstance(data, bytes):
        raise ValueError("Input must be bytes")

    max_size = public_key.key_size // 8 - 66

    if len(data) > max_size:
        raise ValueError(
            f"Message too large for RSA. "
            f"Maximum: {max_size} bytes. "
            f"Use hybrid encryption."
        )

    ciphertext = public_key.encrypt(
        data,
        oaep_padding()
    )

    elapsed = (time.perf_counter() - start) * 1000

    return ciphertext, elapsed


def decrypt(ciphertext, private_key):
    start = time.perf_counter()

    try:
        plaintext = private_key.decrypt(
            ciphertext,
            oaep_padding()
        )

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        return plaintext, elapsed

    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError(
            "RSA decryption failed"
        ) from error


def sign(data, private_key):
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify(data, signature, public_key):
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except InvalidSignature:
        return False


if __name__ == "__main__":

    private_key, public_key = generate_key_pair(3072)

    message = "RSA encryption demonstration".encode()

    ciphertext, encryption_time = encrypt(
        message,
        public_key
    )

    plaintext, decryption_time = decrypt(
        ciphertext,
        private_key
    )

    signature = sign(message, private_key)

    assert plaintext == message
    assert verify(message, signature, public_key)
    assert not verify(b"Modified message", signature, public_key)

    print("Algorithm: RSA-OAEP")
    print("Key size:", public_key.key_size, "bits")
    print("Encryption:", encryption_time, "ms")
    print("Decryption:", decryption_time, "ms")
    print("Recovered message:", plaintext.decode())
    print("Digital signature: VALID")
    print("Modified message verification: REJECTED")
