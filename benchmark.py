import csv
import json
import secrets
import statistics
import platform
import time

from pathlib import Path
from datetime import datetime, timezone
from importlib.metadata import version

import symmetric
import asymmetric
import hybrid


REPETITIONS = 10

DATA_SIZES = [
    1024,
    100 * 1024,
    1024 * 1024,
    10 * 1024 * 1024
]

RSA_SIZES = [2048, 3072, 4096]

REPORTS = Path("reports")
REPORTS.mkdir(exist_ok=True)

results = []


def measure(algorithm, key_size, data,
            encrypt_function, decrypt_function):

    encryption_times = []
    decryption_times = []

    # Warm-up operation.
    package = encrypt_function(data)
    recovered = decrypt_function(package)
    assert recovered == data

    for _ in range(REPETITIONS):

        start = time.perf_counter()
        package = encrypt_function(data)
        encryption_times.append(
            (time.perf_counter() - start) * 1000
        )

        start = time.perf_counter()
        recovered = decrypt_function(package)
        decryption_times.append(
            (time.perf_counter() - start) * 1000
        )

        assert recovered == data

    enc_mean = statistics.mean(encryption_times)
    dec_mean = statistics.mean(decryption_times)

    row = {
        "algorithm": algorithm,
        "key_size_bits": key_size,
        "data_size_bytes": len(data),
        "repetitions": REPETITIONS,
        "encryption_mean_ms": round(enc_mean, 6),
        "decryption_mean_ms": round(dec_mean, 6),
        "encryption_median_ms": round(
            statistics.median(encryption_times), 6
        ),
        "decryption_median_ms": round(
            statistics.median(decryption_times), 6
        ),
        "encryption_stdev_ms": round(
            statistics.stdev(encryption_times), 6
        ),
        "decryption_stdev_ms": round(
            statistics.stdev(decryption_times), 6
        ),
        "integrity": "PASSED"
    }

    results.append(row)

    print(
        f"{algorithm:28} | "
        f"{key_size:9} | "
        f"{len(data):10} bytes | "
        f"ENC {enc_mean:10.4f} ms | "
        f"DEC {dec_mean:10.4f} ms"
    )


def benchmark_aes():

    print("\nAES BENCHMARK")

    key = symmetric.generate_key()

    for size in DATA_SIZES:

        data = secrets.token_bytes(size)

        for mode in ("GCM", "CBC"):

            measure(
                "AES-256-" + mode,
                "256",
                data,
                lambda value: symmetric.encrypt(
                    value, key, mode
                ),
                lambda package: symmetric.decrypt(
                    package, key
                )[0]
            )


def benchmark_rsa():

    print("\nRSA BENCHMARK")

    for key_size in RSA_SIZES:

        private_key, public_key = (
            asymmetric.generate_key_pair(key_size)
        )

        # All sizes fit RSA-2048 with OAEP-SHA256.
        for size in (32, 128, 190):

            data = secrets.token_bytes(size)

            measure(
                "RSA-OAEP-SHA256",
                str(key_size),
                data,
                lambda value: asymmetric.encrypt(
                    value, public_key
                )[0],
                lambda package: asymmetric.decrypt(
                    package, private_key
                )[0]
            )


def benchmark_hybrid():

    print("\nHYBRID BENCHMARK")

    for key_size in RSA_SIZES:

        private_key, public_key = (
            asymmetric.generate_key_pair(key_size)
        )

        for size in DATA_SIZES:

            data = secrets.token_bytes(size)

            measure(
                "AES-GCM+RSA-OAEP",
                f"256+{key_size}",
                data,
                lambda value: hybrid.encrypt(
                    value, public_key
                ),
                lambda package: hybrid.decrypt(
                    package, private_key
                )[0]
            )


def save_reports():

    metadata = {
        "date_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "cryptography": version("cryptography"),
        "repetitions_per_configuration": REPETITIONS,
        "configurations": len(results),
        "measurement_unit": "milliseconds",
        "methodology": (
            "One warm-up followed by ten repetitions. "
            "Includes cryptographic operations and "
            "in-memory package processing. "
            "Excludes file I/O and RSA key generation."
        )
    }

    with open(
        REPORTS / "benchmark-results.json",
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            {
                "metadata": metadata,
                "results": results
            },
            file,
            indent=2
        )

    with open(
        REPORTS / "benchmark-results.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(results[0].keys())
        )

        writer.writeheader()
        writer.writerows(results)

    lines = [
        "# Cryptography Performance Report",
        "",
        "Date: " + metadata["date_utc"],
        "",
        "Platform: " + metadata["platform"],
        "",
        "Python: " + metadata["python"],
        "",
        "Cryptography: " + metadata["cryptography"],
        "",
        "Repetitions: " + str(REPETITIONS),
        "",
        metadata["methodology"],
        "",
        "| Algorithm | Key bits | Bytes | "
        "Encryption ms | Decryption ms | Integrity |",
        "|---|---:|---:|---:|---:|---|"
    ]

    for row in results:

        lines.append(
            f"| {row['algorithm']} "
            f"| {row['key_size_bits']} "
            f"| {row['data_size_bytes']} "
            f"| {row['encryption_mean_ms']:.6f} "
            f"| {row['decryption_mean_ms']:.6f} "
            f"| {row['integrity']} |"
        )

    (REPORTS / "benchmark-report.md").write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    print("\nReports generated successfully.")
    print("Configurations:", len(results))
    print("Measured repetitions:",
          len(results) * REPETITIONS)


if __name__ == "__main__":

    print("=" * 75)
    print("CRYPTOGRAPHY PERFORMANCE BENCHMARK")
    print("=" * 75)

    benchmark_aes()
    benchmark_rsa()
    benchmark_hybrid()
    save_reports()

    print("ALL BENCHMARKS COMPLETED")
