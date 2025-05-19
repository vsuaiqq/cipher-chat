import json
import logging
from fastapi import WebSocket, status, WebSocketDisconnect

from db.models.chat import ChatStatus
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from repositories.chat_repository import ChatRepository

logger = logging.getLogger(__name__)

class WebsocketService:

    def __init__(self, repo: ChatRepository, connection_manager: ConnectionManager):
        self.repo = repo
        self.connection_manager = connection_manager

    async def execute(
        self, 
        websocket: WebSocket, 
        chat_id: str, 
        user_id: str
    ):
        chat = await self.repo.get_chat(chat_id)
    
        participants = await self.repo.get_participants(chat_id)

        if not chat or user_id not in [p.user_id for p in participants]:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        
        await self.connection_manager.connect(chat_id, user_id, websocket)
        
        try:
            chat_status = await self.repo.get_chat_status(chat_id)

            is_ready = chat_status == ChatStatus.active
            await websocket.send_text(json.dumps({
                "type": "chat_status",
                "chat_id": chat_id, 
                "encryption_ready": is_ready
            }))
            
            while True:
                data = await websocket.receive_text()
                try:
                    message = json.loads(data)
                    
                    chat = await self.repo.get_chat(chat_id)
                    participants = await self.repo.get_participants(chat_id)
                    if not chat or user_id not in [p.user_id for p in participants]:
                        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                        return
                    if message.get("type") == "ack":
                        logger.info(f"Message {message.get('message_id')} acknowledged by {user_id}")
                    elif message.get("type") == "ping":
                        await websocket.send_text(json.dumps({"type": "pong"}))
                        
                except json.JSONDecodeError:
                    logger.warning(f"Invalid JSON received from {user_id}")
                    
        except WebSocketDisconnect:
            logger.info(f"WebSocket disconnected for user {user_id}")
        except Exception as e:
            logger.error(f"WebSocket error: {e}")
        finally:
            await self.connection_manager.disconnect(chat_id, user_id)
