from typing import Any

from core.config import Settings
from di.datatypes import InfraClients, Services, KafkaComponents
from infrastructure.messaging.kafka.consumer import KafkaEventConsumer
from infrastructure.messaging.kafka.producer import KafkaEventProducer
from infrastructure.messaging.websocket.connection_manager import ConnectionManager
from services.chat_service import ChatService


def init_services() -> Services:
    chat = ChatService()

    return Services(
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
