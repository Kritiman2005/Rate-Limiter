"""Sliding-window-log rate limiter: at most `max_requests` in any `window` seconds."""
import ipaddress
import math
import threading
import time
from collections import deque
from functools import wraps

from flask import jsonify, make_response, request


def client_ip() -> str:
    """Client address. IPv6 is grouped by /64, since one user usually holds a whole /64."""
    address = request.remote_addr or "unknown"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if ip.version == 4:
        return address
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ipaddress.ip_network((int(ip), 64), strict=False))


class RateLimiter:
    def __init__(self, max_requests: int, window: float, clock=time.monotonic):
        self.max_requests = max_requests
        self.window = window
        self.clock = clock
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._next_sweep = 0.0

    def hit(self, key: str) -> tuple[bool, int, int]:
        """Record one request. Returns (allowed, remaining, seconds_until_a_slot_frees)."""
        with self._lock:
            now = self.clock()
            self._sweep(now)
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.window:
                hits.popleft()

            # Rejected requests are not recorded, so hammering does not extend the block
            allowed = len(hits) < self.max_requests
            if allowed:
                hits.append(now)

            reset = math.ceil(hits[0] + self.window - now)
            return allowed, self.max_requests - len(hits), reset

    def peek(self, key: str) -> tuple[int, int]:
        """(remaining, seconds_until_a_slot_frees) without recording a request."""
        with self._lock:
            cutoff = self.clock() - self.window
            hits = [t for t in self._hits.get(key, ()) if t > cutoff]
            reset = math.ceil(hits[0] - cutoff) if hits else 0
            return self.max_requests - len(hits), reset

    def status(self) -> dict:
        """Current client's standing, for showing in the UI."""
        remaining, reset = self.peek(client_ip())
        return {"limit": self.max_requests, "remaining": remaining, "retry_after": reset}

    def _sweep(self, now: float) -> None:
        """Drop idle clients once per window so memory does not grow forever."""
        if now < self._next_sweep:
            return
        self._next_sweep = now + self.window
        for key in [k for k, h in self._hits.items() if not h or h[-1] <= now - self.window]:
            del self._hits[key]

    def limit(self, view, key_func=client_ip):
        """Decorator for Flask views. A key_func result of None skips this limiter."""

        @wraps(view)
        def wrapper(*args, **kwargs):
            key = key_func()
            if key is None:
                return view(*args, **kwargs)
            allowed, remaining, reset = self.hit(key)
            if allowed:
                response = make_response(view(*args, **kwargs))
            else:
                response = make_response(
                    jsonify(error=f"Too many attempts. Try again in {reset}s.", retry_after=reset),
                    429,
                )
                response.headers["Retry-After"] = str(reset)
            # With stacked limiters, report whichever has the fewest attempts left
            inner = response.headers.get("X-RateLimit-Remaining")
            if inner is None or remaining < int(inner):
                response.headers["X-RateLimit-Limit"] = str(self.max_requests)
                response.headers["X-RateLimit-Remaining"] = str(remaining)
                response.headers["X-RateLimit-Reset"] = str(reset)
            return response

        return wrapper
