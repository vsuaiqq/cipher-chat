from dataclasses import dataclass

from services.chat_service import ChatService
from services.message_service import MessageService
from services.key_service import KeyService
from services.websocket_service import WebsocketService
from repositories.chat_repository import ChatRepository
from infrastructure.messaging.kafka.consumer import KafkaEventConsumer
from infrastructure.messaging.kafka.producer import KafkaEventProducer
from infrastructure.messaging.websocket.connection_manager import ConnectionManager

@dataclass
class Repositories:
    chat: ChatRepository

@dataclass
class KafkaComponents:
    producer: KafkaEventProducer
    consumer: KafkaEventConsumer

@dataclass
class InfraClients:
    websocket: ConnectionManager

@dataclass
class Services:
    chat: ChatService
    message: MessageService
    key: KeyService
    websocket: WebsocketService
