from core.config import Settings
from di.datatypes import KafkaComponents
from messaging.kafka.consumer import KafkaEventConsumer
from messaging.kafka.producer import KafkaEventProducer

def init_kafka_components(settings: Settings) -> KafkaComponents:
    producer = KafkaEventProducer(settings.kafka_bootstrap_servers)
    consumer = KafkaEventConsumer(
        bootstrap_servers=settings.kafka_bootstrap_servers,
        topics=[settings.KAFKA_TOPIC],
        callback=
    )

    return KafkaComponents(
        producer=producer,
        consumer=consumer
    )
