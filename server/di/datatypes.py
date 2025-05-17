from dataclasses import dataclass

from services.chat_service import ChatService
from infrastructure.messaging.kafka.consumer import KafkaEventConsumer
from infrastructure.messaging.kafka.producer import KafkaEventProducer
from infrastructure.messaging.websocket.connection_manager import ConnectionManager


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
