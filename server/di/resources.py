from typing import Any
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import Settings
from di.datatypes import InfraClients, Services, KafkaComponents, Repositories
from infrastructure.messaging.kafka.consumer import KafkaEventConsumer
from infrastructure.messaging.kafka.producer import KafkaEventProducer
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from repositories.chat_repository import ChatRepository
from services.chat_service import ChatService
from services.message_service import MessageService
from services.key_service import KeyService
from services.websocket_service import WebsocketService

def init_repositories(session: AsyncSession) -> Repositories:
    chat = ChatRepository(session)

    return Repositories(
        chat=chat
    )

def init_infra_clients() -> InfraClients:
    websocket = ConnectionManager()

    return InfraClients(
        websocket=websocket
    )

def init_kafka_components(settings: Settings, callback: Any) -> KafkaComponents:
    producer = KafkaEventProducer(settings.kafka_bootstrap_servers)

    consumer = KafkaEventConsumer(
        bootstrap_servers=settings.kafka_bootstrap_servers,
        topics=[settings.KAFKA_TOPIC],
        callback=callback
    )

    return KafkaComponents(
        producer=producer,
        consumer=consumer
    )

def init_services(chat_repository: ChatRepository, producer: KafkaEventProducer, connection_manager: ConnectionManager) -> Services:
    chat = ChatService(chat_repository, connection_manager)

    message = MessageService(chat_repository, producer)

    key = KeyService(chat_repository, connection_manager)
    
    websocket = WebsocketService(chat_repository, connection_manager)

    return Services(
        chat=chat,
        message=message,
        key=key,
        websocket=websocket
    )
