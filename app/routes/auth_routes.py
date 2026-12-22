from flask import Blueprint, jsonify

from ..controllers import auth_controller
from ..middlewares.auth_middleware import login_required, same_origin
from ..middlewares.rate_limiter import RateLimiter


def create_auth_blueprint(
    login_limiter: RateLimiter, account_limiter: RateLimiter, register_limiter: RateLimiter
) -> Blueprint:
    bp = Blueprint("auth", __name__, url_prefix="/api/auth")

    def post(path, view):
        bp.add_url_rule(path, view.__name__, same_origin(view), methods=["POST"])

    # The limiter wraps the controller, so every attempt counts, right password or not
    post("/register", register_limiter.limit(auth_controller.register))
    # Login is limited twice: per client IP, then per account (stops guessing from many IPs)
    per_account = account_limiter.limit(auth_controller.login, auth_controller.account_key)
    post("/login", login_limiter.limit(per_account))
    post("/refresh", auth_controller.refresh)
    # Read-only, so the page can show the real count after a reload
    bp.add_url_rule(
        "/limits",
        "limits",
        lambda: jsonify(login=login_limiter.status(), register=register_limiter.status()),
        methods=["GET"],
    )
    post("/logout", auth_controller.logout)
    bp.add_url_rule("/me", "me", login_required(auth_controller.me), methods=["GET"])

    return bp
