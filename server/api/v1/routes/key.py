import json
from fastapi import APIRouter, HTTPException, status, Depends
from dependency_injector.wiring import inject, Provide
from datetime import datetime

from di.container import Container
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from services.chat_service import ChatService
from api.v1.schemas.key import DHParamsResponse, DHPublicKeyRequest, DHPublicKeyResponse

router = APIRouter(prefix="/key", tags=["Key"])


@router.get("/{chat_id}/dh_params")
@inject
async def get_dh_params(
    chat_id: str,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat])
):
    chat = await chat_service.get_chat(chat_id)
    if not chat or not chat["dh_params"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found or DH params not generated")
    return DHParamsResponse(**chat["dh_params"])


@router.post("/public_key")
@inject
async def store_public_key(
    request: DHPublicKeyRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    connection_manager: ConnectionManager = Depends(Provide[Container.infra_clients.provided.websocket])
):
    chat = await chat_service.get_chat(request.chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    all_keys_exchanged = await chat_service.store_public_key(
        request.chat_id, request.user_id, request.public_key)
    
    other_participant = await chat_service.get_chat_participant(request.chat_id, request.user_id)
    other_public_key = None
    
    if other_participant:
        other_public_key = await chat_service.get_public_key(request.chat_id, other_participant)
    
    if all_keys_exchanged:
        notification = json.dumps({
            "type": "encryption_ready",
            "chat_id": request.chat_id
        })
        await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {
        "status": "success",
        "encryption_ready": all_keys_exchanged,
        "other_participant": other_participant,
        "other_public_key": other_public_key
    }


@router.get("/{chat_id}/participant_key")
@inject
async def get_participant_key(
    chat_id: str, 
    user_id: str,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat])
):
    chat = await chat_service.get_chat(chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    other_participant = await chat_service.get_chat_participant(chat_id, user_id)
    if not other_participant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No other participant found")
    
    other_public_key = await chat_service.get_public_key(chat_id, other_participant)
    if not other_public_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Other participant's public key not available")
    
    return {
        "participant_id": other_participant,
        "public_key": other_public_key
    }
