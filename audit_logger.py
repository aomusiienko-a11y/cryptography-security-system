import logging
from pathlib import Path
from logging.handlers import RotatingFileHandler


def configure_logger():
    directory = Path("logs")
    directory.mkdir(mode=0o700, exist_ok=True)

    logger = logging.getLogger("crypto_security")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        handler = RotatingFileHandler(
            directory / "security.log",
            maxBytes=1024 * 1024,
            backupCount=3,
            encoding="utf-8"
        )

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )

        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


logger = configure_logger()


def log_event(operation, algorithm, status,
              key_size=None, time_ms=None):

    message = (
        f"Operation={operation} | "
        f"Algorithm={algorithm} | "
        f"Status={status}"
    )

    if key_size is not None:
        message += f" | KeySize={key_size}"

    if time_ms is not None:
        message += f" | TimeMs={time_ms:.4f}"

    if status == "SUCCESS":
        logger.info(message)
    else:
        logger.warning(message)
