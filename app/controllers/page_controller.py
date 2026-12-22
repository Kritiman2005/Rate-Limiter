from flask import redirect, render_template, url_for

from ..middlewares.auth_middleware import current_user_id
from ..models import user_model


def login_page():
    return render_template("login.html")


def site_page():
    """The second website. Only reachable with a valid access token."""
    user_id = current_user_id()
    user = user_model.find_by_id(user_id) if user_id else None
    if user is None:
        # The login page will try the refresh token and send the user back here
        return redirect(url_for("pages.login"))
    return render_template("site.html", email=user["email"])
