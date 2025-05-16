from dataclasses import dataclass

from messaging.kafka.consumer import KafkaEventConsumer
from messaging.kafka.producer import KafkaEventProducer


@dataclass
class KafkaComponents:
    producer: KafkaEventProducer
    consumer: KafkaEventConsumer
