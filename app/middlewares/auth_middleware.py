from functools import wraps
from urllib.parse import urlsplit

from flask import g, jsonify, request

from ..utils import cookies, tokens


def current_user_id() -> int | None:
    return tokens.verify_access_token(request.cookies.get(cookies.ACCESS_COOKIE))


def login_required(view):
    """Protect an API view with the access-token cookie."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        user_id = current_user_id()
        if user_id is None:
            return jsonify(error="Not authenticated"), 401
        g.user_id = user_id
        return view(*args, **kwargs)

    return wrapper


def same_origin(view):
    """CSRF defence on top of SameSite: reject POSTs sent by another origin."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            return jsonify(error="Cross-origin request blocked"), 403
        return view(*args, **kwargs)

    return wrapper
