"""Process-local bounded scrypt concurrency limiter for Uvicorn's single API process.

Worst-case memory ceiling: max_concurrent (default 2) * 256 MiB maxmem = 512 MiB.
"""

import asyncio
import contextlib
import math
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class ScryptOverloadedError(Exception):
    """Raised when scrypt concurrency slots and bounded wait queue are exhausted."""

    def __init__(self, retry_after: int = 2) -> None:
        super().__init__("Authentication is temporarily busy; retry shortly.")
        self.retry_after = max(1, retry_after)


class ScryptLimiter:
    """Bounded FIFO admission gate preventing scrypt calls from starving AnyIO's threadpool."""

    def __init__(
        self,
        max_concurrent: int = 2,
        max_waiting: int = 8,
        acquire_timeout: float = 2.0,
    ) -> None:
        if max_concurrent < 1 or max_waiting < 0 or acquire_timeout <= 0:
            raise ValueError("Invalid ScryptLimiter bounds")
        self._max_concurrent = max_concurrent
        self._max_waiting = max_waiting
        self._acquire_timeout = acquire_timeout
        self._retry_after = max(1, math.ceil(acquire_timeout))
        self._in_flight = 0
        self._waiters: deque[asyncio.Future[None]] = deque()

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        await self._acquire()
        try:
            yield
        finally:
            self._release()

    async def _acquire(self) -> None:
        if self._in_flight < self._max_concurrent and not self._waiters:
            self._in_flight += 1
            return
        if len(self._waiters) >= self._max_waiting:
            raise ScryptOverloadedError(self._retry_after)

        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[None] = loop.create_future()
        self._waiters.append(waiter)
        try:
            await asyncio.wait_for(waiter, timeout=self._acquire_timeout)
        except BaseException as error:
            if waiter.done() and not waiter.cancelled():
                # Won the race right as wait_for timed out or cancelled; hand the slot on.
                self._release()
            else:
                if not waiter.done():
                    waiter.cancel()
                with contextlib.suppress(ValueError):
                    self._waiters.remove(waiter)
            if isinstance(error, TimeoutError):
                raise ScryptOverloadedError(self._retry_after) from error
            raise

    def _release(self) -> None:
        while self._waiters:
            waiter = self._waiters.popleft()
            if not waiter.done():
                waiter.set_result(None)
                return
        self._in_flight -= 1
