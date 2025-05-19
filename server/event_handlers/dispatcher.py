import logging
import json

from repositories.chat_repository import ChatRepository
from infrastructure.messaging.websocket.connection_manager import ConnectionManager

logger = logging.getLogger(__name__)


async def process_kafka_message(message, repo: ChatRepository, connection_manager: ConnectionManager):
    try:
        if isinstance(message, dict) and message.get("type") == "new_message":
            chat = await repo.get_chat(message["chat_id"])
            if not chat:
                logger.warning(f"Chat {message['chat_id']} not found for message processing")
                return
                
            await connection_manager.send_message(
                message["chat_id"],
                message["sender"],
                json.dumps({
                    "type": "file" if message['message']["is_file"] else "message",
                    "data": message["message"]
                })
            )
            logger.info(f"Message {message['message'].get('message_id')} processed for chat {message['chat_id']}")     
    except Exception as e:
        logger.error(f"Error processing Kafka message: {e}")
