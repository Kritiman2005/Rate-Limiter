import time

from .database import get_db


def save(user_id: int, token_hash: str, family_id: str, expires_at: int) -> None:
    db = get_db()
    with db:
        db.execute("DELETE FROM refresh_tokens WHERE expires_at <= ?", (int(time.time()),))
        db.execute(
            "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)"
            " VALUES (?, ?, ?, ?)",
            (user_id, token_hash, family_id, expires_at),
        )


def find(token_hash: str):
    return get_db().execute(
        "SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,)
    ).fetchone()


def consume(token_id: int) -> bool:
    """Atomically revoke a token. False means someone already used it."""
    db = get_db()
    with db:
        cursor = db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE id = ? AND revoked = 0", (token_id,)
        )
    return cursor.rowcount == 1


def revoke_family(family_id: str) -> None:
    db = get_db()
    with db:
        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (family_id,))
