from flask import Blueprint

from ..controllers import page_controller

page_bp = Blueprint("pages", __name__)
page_bp.add_url_rule("/", "login", page_controller.login_page)
page_bp.add_url_rule("/site", "site", page_controller.site_page)
