from dependency_injector import containers, providers

from core.config import get_settings
from di.resources import init_kafka_components

class Container(containers.DeclarativeContainer):
    wiring_config = containers.WiringConfiguration(
        modules=[
            "app"
        ]
    )

    config = providers.Singleton(get_settings)

    kafka = providers.Resource(
        init_kafka_components,
        settings=config
    )
