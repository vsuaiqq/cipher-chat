from fastapi import APIRouter, Depends, WebSocket
from dependency_injector.wiring import inject, Provide

from di.container import Container
from services.websocket_service import WebsocketService

router = APIRouter(prefix="/ws", tags=["Websocket"])

@router.websocket("/{chat_id}/{user_id}")
@inject
async def websocket_endpoint(
    websocket: WebSocket, 
    chat_id: str, 
    user_id: str,
    websocket_service: WebsocketService = Depends(Provide[Container.services.provided.websocket])
):
    await websocket_service.execute(websocket, chat_id, user_id)
