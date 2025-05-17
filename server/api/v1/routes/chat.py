import json
from fastapi import APIRouter, HTTPException, status, Depends
from dependency_injector.wiring import inject, Provide
from datetime import datetime

from di.container import Container
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from services.chat_service import ChatService
from api.v1.schemas.chat import CreateChatRequest, JoinChatRequest

router = APIRouter(prefix="/chat", tags=["Chat"])


@router.post("/create", status_code=status.HTTP_201_CREATED)
@inject
async def create_chat(
    request: CreateChatRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat])
):
    supported_algorithms = ["magenta", "camellia"]
    if request.algorithm.lower() not in supported_algorithms:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported algorithm. Supported: {', '.join(supported_algorithms)}"
        )
    chat_id = await chat_service.create_chat(
        request.user_id,
        request.algorithm,
        request.encryption_mode,
        request.padding_mode
    )
    return {"chat_id": chat_id, "status": "created"}


@router.post("/join")
@inject
async def join_chat(
    request: JoinChatRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    connection_manager: ConnectionManager = Depends(Provide[Container.infra_clients.provided.websocket])
):
    if not await chat_service.join_chat(request.chat_id, request.user_id):
        raise HTTPException(status_code=400, detail="Cannot join chat")
    
    chat = await chat_service.get_chat(request.chat_id)
    notification = json.dumps({
        "type": "user_joined",
        "chat_id": request.chat_id,
        "user_id": request.user_id,
        "status": chat["status"]
    })
    await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {
        "status": "success",
        "algorithm": chat["algorithm"],
        "padding_mode": chat["padding_mode"],
        "encryption_mode": chat["encryption_mode"]
    }


@router.post("/leave")
@inject
async def leave_chat(
    request: JoinChatRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    connection_manager: ConnectionManager = Depends(Provide[Container.infra_clients.provided.websocket])
):
    if not await chat_service.leave_chat(request.chat_id, request.user_id):
        raise HTTPException(status_code=400, detail="Cannot leave chat")

    notification = json.dumps({
        "type": "user_left",
        "chat_id": request.chat_id,
        "user_id": request.user_id
    })
    await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {"status": "success"}


@router.post("/close")
@inject
async def close_chat(
    request: JoinChatRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    connection_manager: ConnectionManager = Depends(Provide[Container.infra_clients.provided.websocket])
):
    if not await chat_service.close_chat(request.chat_id, request.user_id):
        raise HTTPException(status_code=400, detail="Cannot close chat")
    
    notification = json.dumps({
        "type": "chat_closed",
        "chat_id": request.chat_id,
        "closed_by": request.user_id,
        "timestamp": datetime.utcnow().isoformat()
    })
    await connection_manager.send_message(request.chat_id, "system", notification)

    return {"status": "success"}
