from flask import current_app

ACCESS_COOKIE = "access_token"
REFRESH_COOKIE = "refresh_token"
REFRESH_PATH = "/api/auth"  # the refresh token is only ever sent to auth endpoints


def _flags() -> dict:
    return {
        "httponly": True,
        "secure": current_app.config["COOKIE_SECURE"],
        "samesite": current_app.config["COOKIE_SAMESITE"],
    }


def set_auth_cookies(response, access_token: str, refresh_token: str, refresh_max_age: int):
    response.set_cookie(
        ACCESS_COOKIE, access_token,
        max_age=current_app.config["ACCESS_TOKEN_TTL"], path="/", **_flags(),
    )
    response.set_cookie(
        REFRESH_COOKIE, refresh_token, max_age=refresh_max_age, path=REFRESH_PATH, **_flags()
    )
    return response


def clear_auth_cookies(response):
    response.delete_cookie(ACCESS_COOKIE, path="/", **_flags())
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_PATH, **_flags())
    return response
