import base64
import copy
import secrets

import pytest

import symmetric
import asymmetric
import hybrid
import key_manager


MESSAGE = "Cryptography security test".encode("utf-8")


@pytest.fixture(scope="module")
def rsa_keys():
    return asymmetric.generate_key_pair(2048)


def damage(data):
    raw = bytearray(base64.b64decode(data))
    raw[0] ^= 1
    return base64.b64encode(raw).decode("ascii")


def test_aes_key_generation():
    key1 = symmetric.generate_key()
    key2 = symmetric.generate_key()

    assert len(key1) == 32
    assert key1 != key2


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_aes_encryption(mode):
    key = symmetric.generate_key()

    package = symmetric.encrypt(MESSAGE, key, mode)
    result, elapsed = symmetric.decrypt(package, key)

    assert result == MESSAGE
    assert elapsed >= 0


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_random_salt(mode):
    key = symmetric.generate_key()

    first = symmetric.encrypt(MESSAGE, key, mode)
    second = symmetric.encrypt(MESSAGE, key, mode)

    assert first["salt"] != second["salt"]
    assert first["ciphertext"] != second["ciphertext"]


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_damaged_ciphertext(mode):
    key = symmetric.generate_key()

    package = symmetric.encrypt(MESSAGE, key, mode)

    package["ciphertext"] = damage(
        package["ciphertext"]
    )

    with pytest.raises(ValueError):
        symmetric.decrypt(package, key)


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_wrong_aes_key(mode):
    key = symmetric.generate_key()
    wrong_key = symmetric.generate_key()

    package = symmetric.encrypt(MESSAGE, key, mode)

    with pytest.raises(ValueError):
        symmetric.decrypt(package, wrong_key)


def test_invalid_key_size():
    with pytest.raises(ValueError):
        symmetric.encrypt(MESSAGE, b"invalid")


def test_invalid_aes_mode():
    with pytest.raises(ValueError):
        symmetric.encrypt(
            MESSAGE,
            symmetric.generate_key(),
            "INVALID"
        )


def test_invalid_base64():
    key = symmetric.generate_key()
    package = symmetric.encrypt(MESSAGE, key)

    package["ciphertext"] = "INVALID!!!"

    with pytest.raises(ValueError):
        symmetric.decrypt(package, key)


def test_rsa_encryption(rsa_keys):
    private_key, public_key = rsa_keys

    ciphertext, elapsed = asymmetric.encrypt(
        MESSAGE,
        public_key
    )

    plaintext, decrypt_time = asymmetric.decrypt(
        ciphertext,
        private_key
    )

    assert plaintext == MESSAGE
    assert elapsed >= 0
    assert decrypt_time >= 0


def test_rsa_message_too_large(rsa_keys):
    _, public_key = rsa_keys

    with pytest.raises(ValueError):
        asymmetric.encrypt(
            secrets.token_bytes(1024),
            public_key
        )


def test_invalid_rsa_key_size():
    with pytest.raises(ValueError):
        asymmetric.generate_key_pair(1024)


def test_digital_signature(rsa_keys):
    private_key, public_key = rsa_keys

    signature = asymmetric.sign(
        MESSAGE,
        private_key
    )

    assert asymmetric.verify(
        MESSAGE,
        signature,
        public_key
    )


def test_modified_message(rsa_keys):
    private_key, public_key = rsa_keys

    signature = asymmetric.sign(
        MESSAGE,
        private_key
    )

    assert not asymmetric.verify(
        b"Modified message",
        signature,
        public_key
    )


def test_modified_signature(rsa_keys):
    private_key, public_key = rsa_keys

    signature = bytearray(
        asymmetric.sign(MESSAGE, private_key)
    )

    signature[0] ^= 1

    assert not asymmetric.verify(
        MESSAGE,
        bytes(signature),
        public_key
    )


def test_pem_export(rsa_keys, tmp_path):
    private_key, public_key = rsa_keys

    password = secrets.token_hex(24).encode()

    private_path, public_path = asymmetric.save_keys(
        private_key,
        public_key,
        password,
        tmp_path
    )

    assert b"ENCRYPTED PRIVATE KEY" in (
        private_path.read_bytes()
    )

    loaded_private = asymmetric.load_private_key(
        private_path,
        password
    )

    loaded_public = asymmetric.load_public_key(
        public_path
    )

    assert loaded_private.key_size == 2048
    assert loaded_public.key_size == 2048

    with pytest.raises(ValueError):
        asymmetric.load_private_key(
            private_path,
            b"incorrect-password"
        )


def test_invalid_pem(tmp_path):
    path = tmp_path / "invalid.pem"
    path.write_text("Not a valid PEM key")

    with pytest.raises(ValueError):
        asymmetric.load_public_key(path)


def test_hybrid_encryption(rsa_keys):
    private_key, public_key = rsa_keys

    package = hybrid.encrypt(MESSAGE, public_key)

    plaintext, elapsed = hybrid.decrypt(
        package,
        private_key
    )

    assert plaintext == MESSAGE
    assert elapsed >= 0


def test_hybrid_large_data(rsa_keys):
    private_key, public_key = rsa_keys

    data = secrets.token_bytes(1024 * 1024)

    package = hybrid.encrypt(data, public_key)

    plaintext, _ = hybrid.decrypt(
        package,
        private_key
    )

    assert plaintext == data


def test_hybrid_damaged_data(rsa_keys):
    private_key, public_key = rsa_keys

    package = hybrid.encrypt(MESSAGE, public_key)

    modified = copy.deepcopy(package)

    modified["encrypted_data"]["ciphertext"] = damage(
        modified["encrypted_data"]["ciphertext"]
    )

    with pytest.raises(ValueError):
        hybrid.decrypt(modified, private_key)


def test_hybrid_wrong_private_key(rsa_keys):
    _, public_key = rsa_keys

    wrong_private, _ = asymmetric.generate_key_pair(2048)

    package = hybrid.encrypt(MESSAGE, public_key)

    with pytest.raises(ValueError):
        hybrid.decrypt(package, wrong_private)


def test_secure_key_storage(tmp_path):
    password = secrets.token_hex(24).encode()

    filename = key_manager.create_key(
        password,
        tmp_path
    )

    key, metadata = key_manager.load_key(
        filename,
        password,
        for_encryption=True
    )

    assert len(key) == 32
    assert metadata["algorithm"] == "AES-256"

    assert base64.b64encode(key) not in (
        filename.read_bytes()
    )


def test_wrong_storage_password(tmp_path):
    password = secrets.token_hex(24).encode()

    filename = key_manager.create_key(
        password,
        tmp_path
    )

    with pytest.raises(ValueError):
        key_manager.load_key(
            filename,
            b"incorrect-password"
        )


def test_short_password(tmp_path):
    with pytest.raises(ValueError):
        key_manager.create_key(
            b"short",
            tmp_path
        )


def test_key_rotation(tmp_path):
    password = secrets.token_hex(24).encode()

    old_file = key_manager.create_key(
        password,
        tmp_path
    )

    old_key, old_metadata = key_manager.load_key(
        old_file,
        password
    )

    result = key_manager.rotate_key(
        old_file,
        password,
        tmp_path
    )

    new_key, new_metadata = key_manager.load_key(
        result["new_key_file"],
        password
    )

    assert old_key != new_key

    assert (
        old_metadata["key_id"]
        != new_metadata["key_id"]
    )

    assert old_file.exists()


def test_expired_key(tmp_path, monkeypatch):
    monkeypatch.setattr(
        key_manager,
        "ROTATION_DAYS",
        -1
    )

    password = secrets.token_hex(24).encode()

    filename = key_manager.create_key(
        password,
        tmp_path
    )

    assert key_manager.rotation_required(
        filename,
        password
    )

    with pytest.raises(ValueError):
        key_manager.load_key(
            filename,
            password,
            for_encryption=True
        )

    key, _ = key_manager.load_key(
        filename,
        password
    )

    assert len(key) == 32


def test_console_application(monkeypatch, capsys):
    import main

    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "0"
    )

    main.main()

    output = capsys.readouterr().out

    assert "CRYPTOGRAPHY SECURITY SYSTEM" in output
    assert "Application closed" in output


def test_audit_logging(caplog):
    from audit_logger import logger, log_event

    with caplog.at_level("INFO", logger=logger.name):
        logger.addHandler(caplog.handler)

        try:
            log_event(
                "ENCRYPT",
                "AES-256-GCM",
                "SUCCESS",
                256,
                1.5
            )

            log_event(
                "DECRYPT",
                "AES-256-GCM",
                "FAILED"
            )

        finally:
            logger.removeHandler(caplog.handler)

    assert "Operation=ENCRYPT" in caplog.text
    assert "Status=SUCCESS" in caplog.text
    assert "Status=FAILED" in caplog.text
