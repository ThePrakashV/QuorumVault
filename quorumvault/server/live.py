"""Tell open pages that something changed, over a WebSocket.

A message says only what kind of thing changed. The page then asks the normal
API, which checks permissions, so this channel can't leak anything.

The list of open pages is in the memory of this process. Run one server
process, or replace Hub with PostgreSQL LISTEN/NOTIFY.
"""

import asyncio
from typing import Callable, Iterable

from fastapi import WebSocket
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocketDisconnect

from .auth import COOKIE

PER_USER = 10
RECHECK_SECONDS = 30


class Hub:
    def __init__(self):
        self._pages: dict[int, set[asyncio.Queue]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def tell(self, user_ids: Iterable[int], what: str) -> None:
        """Safe to call from the threads in which the API functions run."""
        if self._loop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._put, set(user_ids), what)

    def _put(self, user_ids: set[int], what: str) -> None:
        for user_id in user_ids:
            for queue in self._pages.get(user_id, ()):
                if queue.qsize() < 20:  # a page that is this far behind reloads anyway
                    queue.put_nowait(what)

    async def serve(self, socket: WebSocket, origin: str,
                    find_user_id: Callable[[str | None], int | None]) -> None:
        # Browsers send cookies with WebSockets from any site, but also the true origin.
        token = socket.cookies.get(COOKIE)
        user_id = None
        if socket.headers.get("origin") == origin:
            user_id = await run_in_threadpool(find_user_id, token)
        if user_id is None or len(self._pages.get(user_id, ())) >= PER_USER:
            await socket.close(1008)
            return
        self._loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()
        self._pages.setdefault(user_id, set()).add(queue)
        await socket.accept()
        gone = asyncio.create_task(self._until_closed(socket))
        try:
            while not gone.done():
                item = asyncio.create_task(queue.get())
                await asyncio.wait({item, gone}, timeout=RECHECK_SECONDS,
                                   return_when=asyncio.FIRST_COMPLETED)
                if gone.done():
                    item.cancel()
                elif item.done():
                    await socket.send_json({"changed": item.result()})
                else:
                    item.cancel()
                    if await run_in_threadpool(find_user_id, token) is None:
                        await socket.close(1008)  # logged out in the meantime
                        break
        except (WebSocketDisconnect, RuntimeError):
            pass  # the page was closed while we were sending
        finally:
            gone.cancel()
            self._pages[user_id].discard(queue)
            if not self._pages[user_id]:
                del self._pages[user_id]

    @staticmethod
    async def _until_closed(socket: WebSocket) -> None:
        while (await socket.receive())["type"] != "websocket.disconnect":
            pass  # pages have nothing to say
