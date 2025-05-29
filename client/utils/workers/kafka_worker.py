import asyncio
from PyQt5.QtCore import QObject, pyqtSignal

class KafkaWorker(QObject):
    message_received = pyqtSignal(dict)

    def __init__(self, kafka_consumer):
        super().__init__()
        self.consumer = kafka_consumer
        self._loop = asyncio.new_event_loop()

    def start(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_until_complete(self.run_consumer())

    async def run_consumer(self):
        await self.consumer.start()
        try:
            async for msg in self.consumer:
                self.message_received.emit(msg.value)
        finally:
            await self.consumer.stop()
