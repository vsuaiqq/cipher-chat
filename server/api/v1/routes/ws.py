import json
import logging
from fastapi import APIRouter, HTTPException, status, Depends, WebSocket, WebSocketDisconnect
from dependency_injector.wiring import inject, Provide
from datetime import datetime

from di.container import Container
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from services.chat_service import ChatService
from api.v1.schemas.key import DHParamsResponse, DHPublicKeyRequest, DHPublicKeyResponse

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ws", tags=["Websocket"])


@router.websocket("/{chat_id}/{user_id}")
@inject
async def websocket_endpoint(
    websocket: WebSocket, 
    chat_id: str, 
    user_id: str,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    connection_manager: ConnectionManager = Depends(Provide[Container.infra_clients.provided.websocket])
):
    chat = await chat_service.get_chat(chat_id)
    if not chat or user_id not in chat["participants"]:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    
    await connection_manager.connect(chat_id, user_id, websocket)
    
    try:
        is_ready = await chat_service.is_chat_ready(chat_id)
        await websocket.send_text(json.dumps({
            "type": "chat_status",
            "chat_id": chat_id, 
            "encryption_ready": is_ready
        }))
        
        while True:
            data = await websocket.receive_text()
            try:
                message = json.loads(data)
                
                chat = await chat_service.get_chat(chat_id)
                if not chat or user_id not in chat["participants"]:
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
        await connection_manager.disconnect(chat_id, user_id)
