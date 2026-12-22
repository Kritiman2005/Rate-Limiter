"""Request handling for authentication. Tokens leave the server only as cookies."""
import re
import time
import uuid

from flask import current_app, g, jsonify, make_response, request

from ..models import token_model, user_model
from ..utils import cookies, tokens

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _read_credentials() -> tuple[str, str]:
    try:
        data = request.get_json(silent=True)
    except RecursionError:  # absurdly nested JSON
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    email, password = data.get("email"), data.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return "", ""
    try:
        email.encode(), password.encode()
    except UnicodeEncodeError:  # lone surrogates cannot be hashed or stored
        return "", ""
    return email.strip().lower(), password


def account_key() -> str | None:
    """Rate-limit key for the account being signed in to."""
    return _read_credentials()[0][:254] or None


def _start_session(user, family_id: str, expires_at: int, status: int = 200):
    """Issue a new token pair, store the refresh hash, attach both cookies."""
    refresh_token = tokens.create_refresh_token()
    token_model.save(user["id"], tokens.hash_token(refresh_token), family_id, expires_at)
    response = make_response(jsonify(user={"email": user["email"]}), status)
    return cookies.set_auth_cookies(
        response,
        tokens.create_access_token(user["id"]),
        refresh_token,
        expires_at - int(time.time()),
    )


def _new_session(user, status: int = 200):
    expires_at = int(time.time()) + current_app.config["REFRESH_TOKEN_TTL"]
    return _start_session(user, uuid.uuid4().hex, expires_at, status)


def _reject(message: str):
    return cookies.clear_auth_cookies(make_response(jsonify(error=message), 401))


def register():
    email, password = _read_credentials()
    if not EMAIL_RE.match(email) or len(email) > 254:
        return jsonify(error="Enter a valid email"), 400
    if not 8 <= len(password) <= 128:
        return jsonify(error="Password must be 8 to 128 characters"), 400
    user_id = user_model.create(email, password)
    if user_id is None:
        return jsonify(error="That email is already registered"), 409
    return _new_session(user_model.find_by_id(user_id), 201)


def login():
    email, password = _read_credentials()
    if not email or not password:
        return jsonify(error="Email and password are required"), 400
    user = user_model.verify_credentials(email, password)
    if user is None:
        return jsonify(error="Invalid email or password"), 401
    return _new_session(user)


def refresh():
    """Rotate the refresh token. Reusing an old one revokes the whole login session."""
    raw = request.cookies.get(cookies.REFRESH_COOKIE)
    record = token_model.find(tokens.hash_token(raw)) if raw else None
    if record is None:
        return _reject("Please sign in")
    if record["expires_at"] <= time.time():
        return _reject("Session expired")
    if not token_model.consume(record["id"]):
        token_model.revoke_family(record["family_id"])
        return _reject("Session revoked")
    user = user_model.find_by_id(record["user_id"])
    # Keep the original expiry so a session cannot be extended forever
    return _start_session(user, record["family_id"], record["expires_at"])


def logout():
    raw = request.cookies.get(cookies.REFRESH_COOKIE)
    record = token_model.find(tokens.hash_token(raw)) if raw else None
    if record:
        token_model.revoke_family(record["family_id"])
    return cookies.clear_auth_cookies(make_response(jsonify(message="Signed out")))


def me():
    user = user_model.find_by_id(g.user_id)
    if user is None:
        return _reject("Not authenticated")
    return jsonify(user={"email": user["email"]})
