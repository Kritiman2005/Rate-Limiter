import sqlite3

from werkzeug.security import check_password_hash, generate_password_hash

from .database import get_db

# Checked when the email is unknown, so response time does not reveal which emails exist
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def create(email: str, password: str) -> int | None:
    """Returns the new user id, or None if the email is taken."""
    db = get_db()
    try:
        with db:
            cursor = db.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email, generate_password_hash(password)),
            )
    except sqlite3.IntegrityError:
        return None
    return cursor.lastrowid


def find_by_email(email: str):
    return get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def find_by_id(user_id: int):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def verify_credentials(email: str, password: str):
    user = find_by_email(email)
    matches = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
    return user if user and matches else None
