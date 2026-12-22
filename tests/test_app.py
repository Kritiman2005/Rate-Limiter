import os
import tempfile
import unittest

from app import DEMO_EMAIL, DEMO_PASSWORD, create_app
from app.middlewares.rate_limiter import RateLimiter

HTTPS = "https://localhost"


class LimiterTest(unittest.TestCase):
    def test_five_per_sliding_minute(self):
        now = [0.0]
        limiter = RateLimiter(5, 60, clock=lambda: now[0])
        for second in range(5):
            now[0] = second * 10  # hits at 0, 10, 20, 30, 40
            self.assertTrue(limiter.hit("a")[0])
        now[0] = 59
        self.assertEqual(limiter.hit("a"), (False, 0, 1))
        self.assertTrue(limiter.hit("b")[0])  # other clients are unaffected
        now[0] = 60
        self.assertTrue(limiter.hit("a")[0])  # only the oldest hit has expired
        self.assertFalse(limiter.hit("a")[0])


class AuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(
            {"DATABASE": os.path.join(self.tmp.name, "t.db"), "SECRET_KEY": "k" * 64}
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, path, **kwargs):
        return self.client.post(f"/api/auth/{path}", base_url=HTTPS, **kwargs)

    def login(self, password=DEMO_PASSWORD):
        return self.post("login", json={"email": DEMO_EMAIL, "password": password})

    def refresh_cookie(self):
        return self.client.get_cookie("refresh_token", domain="localhost", path="/api/auth").value

    def test_sixth_attempt_is_blocked(self):
        for _ in range(5):
            self.assertEqual(self.login("wrong-password").status_code, 401)
        response = self.login()
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response.headers)

    def attempt(self, ip, email=DEMO_EMAIL, **kwargs):
        kwargs = kwargs or {"json": {"email": email, "password": "wrong-password"}}
        return self.post("login", environ_base={"REMOTE_ADDR": ip}, **kwargs).status_code

    def test_one_account_from_many_ips_is_blocked(self):
        codes = [self.attempt(f"10.0.0.{i}") for i in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        self.assertEqual(self.attempt("10.0.1.1", "other@example.com"), 401)

    def test_ipv6_addresses_in_one_subnet_share_a_limit(self):
        codes = [self.attempt(f"2001:db8::{i}", f"u{i}@example.com") for i in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])

    def test_unhashable_or_nested_bodies_are_rejected(self):
        bodies = ['{"email":"demo@example.com","password":"\\ud800"}', "[" * 15000]
        for body in bodies:
            code = self.attempt("10.0.0.1", data=body, content_type="application/json")
            self.assertEqual(code, 400)

    def test_limits_reports_without_counting(self):
        def state():
            return self.client.get("/api/auth/limits", base_url=HTTPS).get_json()["login"]

        self.assertEqual(state(), {"limit": 5, "remaining": 5, "retry_after": 0})
        for _ in range(5):
            self.login("wrong-password")
        for _ in range(3):  # reading must not use up or extend anything
            self.assertEqual(state()["remaining"], 0)
        self.assertGreater(state()["retry_after"], 0)

    def test_tokens_are_only_in_secure_cookies(self):
        response = self.login()
        cookies = response.headers.getlist("Set-Cookie")
        self.assertEqual(len(cookies), 2)
        for cookie in cookies:
            for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
                self.assertIn(flag, cookie)
        self.assertEqual(set(response.get_json()), {"user"})

    def test_site_is_protected(self):
        self.assertEqual(self.client.get("/site", base_url=HTTPS).status_code, 302)
        self.login()
        self.assertEqual(self.client.get("/site", base_url=HTTPS).status_code, 200)

    def test_rotation_and_reuse_detection(self):
        self.login()
        old = self.refresh_cookie()
        self.assertEqual(self.post("refresh").status_code, 200)
        new = self.refresh_cookie()
        self.assertNotEqual(old, new)
        for token in (old, new):  # replaying the old one also kills the new one
            self.client.set_cookie("refresh_token", token, domain="localhost", path="/api/auth")
            self.assertEqual(self.post("refresh").status_code, 401)

    def test_logout_revokes_refresh_token(self):
        self.login()
        token = self.refresh_cookie()
        self.post("logout")
        self.client.set_cookie("refresh_token", token, domain="localhost", path="/api/auth")
        self.assertEqual(self.post("refresh").status_code, 401)

    def test_cross_origin_post_is_blocked(self):
        response = self.post("logout", headers={"Origin": "http://localhost:3000"})
        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
