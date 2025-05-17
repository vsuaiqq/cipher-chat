from fastapi import APIRouter, HTTPException, status, Depends
from dependency_injector.wiring import inject, Provide
from datetime import datetime
from uuid import uuid4

from di.container import Container
from infrastructure.messaging.kafka.producer import KafkaEventProducer
from services.chat_service import ChatService
from api.v1.schemas.message import SendMessageRequest

router = APIRouter(prefix="/message", tags=["Message"])


@router.post("/send")
@inject
async def send_message(
    request: SendMessageRequest,
    chat_service: ChatService = Depends(Provide[Container.services.provided.chat]),
    producer: KafkaEventProducer = Depends(Provide[Container.kafka_components.provided.producer])
):
    chat = await chat_service.get_chat(request.chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    if request.user_id not in chat["participants"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant")

    if not await chat_service.is_chat_ready(request.chat_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Encryption not established for this chat")
    
    try:
        message = {
            "message_id": str(uuid4()),
            "chat_id": request.chat_id,
            "sender": request.user_id,
            "encrypted_message": request.encrypted_message,
            "iv_nonce": request.iv_nonce,
            "encryption_mode": request.encryption_mode,
            "padding_mode": request.padding_mode,
            "algorithm": chat["algorithm"],
            "is_file": request.is_file,
            "file_name": request.file_name,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        await producer.send_event("chat_messages", {
            "type": "new_message",
            "chat_id": request.chat_id,
            "sender": request.user_id,
            "message": message
        })
        
        return {"status": "success", "message_id": message["message_id"]}
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to send message: {str(e)}")
