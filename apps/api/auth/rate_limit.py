from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class LoginRateLimiter:
    """In-memory sliding-window rate limiter keyed by client IP and username."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_attempts: dict[str, deque[float]] = defaultdict(deque)
        self._user_attempts: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, bucket: deque[float], *, now: float, window: int) -> None:
        cutoff = now - float(window)
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def is_limited(
        self,
        *,
        client_ip: str,
        username: str,
        max_attempts: int,
        window_seconds: int,
    ) -> bool:
        now = time.monotonic()
        norm_ip = client_ip.strip() or "unknown"
        norm_user = username.strip().lower()
        with self._lock:
            ip_q = self._ip_attempts.get(norm_ip)
            user_q = self._user_attempts.get(norm_user)
            if ip_q is not None:
                self._prune(ip_q, now=now, window=window_seconds)
                if not ip_q:
                    self._ip_attempts.pop(norm_ip, None)
                    ip_q = None
            if user_q is not None:
                self._prune(user_q, now=now, window=window_seconds)
                if not user_q:
                    self._user_attempts.pop(norm_user, None)
                    user_q = None
            return (ip_q is not None and len(ip_q) >= max_attempts) or (
                user_q is not None and len(user_q) >= max_attempts
            )

    def record_failure(self, *, client_ip: str, username: str) -> None:
        now = time.monotonic()
        norm_ip = client_ip.strip() or "unknown"
        norm_user = username.strip().lower()
        with self._lock:
            self._ip_attempts[norm_ip].append(now)
            self._user_attempts[norm_user].append(now)

    def reset_for_user(self, *, client_ip: str, username: str) -> None:
        norm_user = username.strip().lower()
        with self._lock:
            # Clear only the authenticated username's counter so logging into
            # one account from an IP never resets IP-level brute-force limits.
            self._user_attempts.pop(norm_user, None)

    def clear_all(self) -> None:
        with self._lock:
            self._ip_attempts.clear()
            self._user_attempts.clear()


LOGIN_RATE_LIMITER = LoginRateLimiter()
