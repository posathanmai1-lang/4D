"""
Per-target Token Bucket Rate Limiter (PHASE 5).
Default 5 req/sec, configurable via RATE_LIMIT_RPS env var.
Respects Retry-After and performs backoff on 429/503.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Dict, Optional


class TokenBucket:
    def __init__(self, rate: float = 5.0, capacity: float = 5.0):
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_update = time.monotonic()
        self.lock = asyncio.Lock()
        self.backoff_until = 0.0

    async def acquire(self) -> None:
        async with self.lock:
            now = time.monotonic()
            if now < self.backoff_until:
                sleep_sec = self.backoff_until - now
                await asyncio.sleep(sleep_sec)
                now = time.monotonic()

            # Replenish tokens
            elapsed = now - self.last_update
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_update = now

            if self.tokens < 1.0:
                needed = 1.0 - self.tokens
                wait_sec = needed / self.rate
                await asyncio.sleep(wait_sec)
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.last_update) * self.rate)
                self.last_update = now

            self.tokens = max(0.0, self.tokens - 1.0)


    def trigger_waf_throttle(self, delay_sec: float = 3.0) -> None:
        """Throttle requests heavily to prevent ban upon encountering WAF."""
        self.rate = 1.0 / max(delay_sec, 1.0)
        self.capacity = 1.0
        self.tokens = 0.0
        self.backoff_until = max(self.backoff_until, time.monotonic() + delay_sec)

    def trigger_backoff(self, retry_after: Optional[float] = None) -> None:
        wait = float(retry_after) if retry_after is not None else 2.0
        self.backoff_until = max(self.backoff_until, time.monotonic() + wait)
        self.tokens = 0.0


_WAF_THROTTLED: set[str] = set()


def trigger_waf_throttle(target: str, delay_sec: float = 3.0) -> None:
    norm = target.rstrip("/")
    _WAF_THROTTLED.add(norm)
    bucket = get_bucket(norm)
    bucket.trigger_waf_throttle(delay_sec)


def is_waf_throttled(target: str) -> bool:
    return target.rstrip("/") in _WAF_THROTTLED


_BUCKETS: Dict[str, TokenBucket] = {}
_DEFAULT_RATE = float(os.getenv("RATE_LIMIT_RPS", "5.0"))


def get_bucket(target: str) -> TokenBucket:
    norm = target.rstrip("/")
    if norm not in _BUCKETS:
        _BUCKETS[norm] = TokenBucket(rate=_DEFAULT_RATE, capacity=_DEFAULT_RATE)
    return _BUCKETS[norm]


async def acquire(target: str) -> None:
    bucket = get_bucket(target)
    await bucket.acquire()


def backoff(target: str, retry_after: Optional[float] = None) -> None:
    bucket = get_bucket(target)
    bucket.trigger_backoff(retry_after)
