import os
import secrets


class Config:
    ACCESS_TOKEN_TTL = int(os.getenv("ACCESS_TOKEN_TTL", 15 * 60))  # seconds
    REFRESH_TOKEN_TTL = int(os.getenv("REFRESH_TOKEN_TTL", 7 * 24 * 3600))

    RATE_LIMIT_MAX = 5
    RATE_LIMIT_WINDOW = 60  # seconds

    COOKIE_SECURE = True
    COOKIE_SAMESITE = "Strict"

    SEED_DEMO_USER = os.getenv("SEED_DEMO_USER", "1") == "1"
    MAX_CONTENT_LENGTH = 16 * 1024


def load_secret_key(instance_path: str) -> str:
    """Use SECRET_KEY from the environment, or generate one once and keep it in instance/."""
    if os.getenv("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(instance_path, "secret_key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()
