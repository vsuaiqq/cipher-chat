from dependency_injector import containers, providers

from core.config import get_settings
from di.resources import init_infra_clients, init_services, init_kafka_components
from event_handlers.dispatcher import process_kafka_message


class Container(containers.DeclarativeContainer):
    wiring_config = containers.WiringConfiguration(
        modules=[
            "api.v1.routes.chat",
            "api.v1.routes.key",
            "api.v1.routes.message",
            "api.v1.routes.ws"
        ]
    )

    config = providers.Singleton(get_settings)

    services = providers.Singleton(
        init_services
    )

    infra_clients = providers.Resource(
        init_infra_clients
    )

    kafka_components = providers.Resource(
        init_kafka_components,
        settings=config,
        callback=providers.Callable(
            lambda chat_service, connection_manager: lambda event: process_kafka_message(event, chat_service, connection_manager),
            chat_service=services.provided.chat,
            connection_manager=infra_clients.provided.websocket
        ),
    )
