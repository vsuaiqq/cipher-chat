from typing import Dict, List
from collections import defaultdict
import asyncio
import logging
from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self):
        self._connections: Dict[str, Dict[str, WebSocket]] = defaultdict(dict)
        self._lock = asyncio.Lock()

    async def connect(self, chat_id: str, user_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[chat_id][user_id] = websocket
            logger.info(f"User {user_id} connected to chat {chat_id}")

    async def disconnect(self, chat_id: str, user_id: str) -> None:
        async with self._lock:
            chat = self._connections.get(chat_id)
            if chat and user_id in chat:
                del chat[user_id]
                logger.info(f"User {user_id} disconnected from chat {chat_id}")
                if not chat:
                    del self._connections[chat_id]

    async def send_message(self, chat_id: str, sender_id: str, message: str) -> None:
        async with self._lock:
            chat = self._connections.get(chat_id, {})
            for uid, ws in chat.items():
                if uid != sender_id:
                    await self._safe_send(ws, message, chat_id, uid)

    async def broadcast(self, chat_id: str, message: str) -> None:
        async with self._lock:
            chat = self._connections.get(chat_id, {})
            for uid, ws in chat.items():
                await self._safe_send(ws, message, chat_id, uid)

    async def send_to_user(self, chat_id: str, user_id: str, message: str) -> None:
        async with self._lock:
            ws = self._connections.get(chat_id, {}).get(user_id)
            if ws:
                await self._safe_send(ws, message, chat_id, user_id)

    def get_users(self, chat_id: str) -> List[str]:
        return list(self._connections.get(chat_id, {}).keys())

    def get_all_active_chats(self) -> List[str]:
        return list(self._connections.keys())

    async def _safe_send(self, websocket: WebSocket, message: str, chat_id: str, user_id: str) -> None:
        try:
            await websocket.send_text(message)
        except WebSocketDisconnect:
            logger.warning(f"WebSocket disconnected: {user_id} in chat {chat_id}")
            await self.disconnect(chat_id, user_id)
        except Exception as e:
            logger.error(f"Error sending message to {user_id} in chat {chat_id}: {e}")
            await self.disconnect(chat_id, user_id)
