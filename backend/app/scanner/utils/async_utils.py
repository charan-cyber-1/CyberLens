"""Small helpers for running blocking (sync) I/O from async scanner modules."""

import asyncio
import functools
from typing import Awaitable, Callable, TypeVar

T = TypeVar("T")


async def run_blocking(func: Callable[..., T], *args, **kwargs) -> T:
    """
    Run a blocking, synchronous function in the default executor so it
    doesn't block the event loop. Used for libraries that have no async
    API (WHOIS, ssl.SSLSocket, DNS resolvers without async support).
    """
    loop = asyncio.get_running_loop()
    call = functools.partial(func, *args, **kwargs)
    return await loop.run_in_executor(None, call)


async def with_timeout(coro: Awaitable[T], seconds: float, module: str) -> T:
    """Wrap a coroutine with a timeout, raising asyncio.TimeoutError on expiry."""
    return await asyncio.wait_for(coro, timeout=seconds)
