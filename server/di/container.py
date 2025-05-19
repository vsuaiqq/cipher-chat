from dependency_injector import containers, providers

from core.config import get_settings
from di.resources import (
    init_infra_clients,
    init_services,
    init_kafka_components,
    init_repositories,
)
from event_handlers.dispatcher import process_kafka_message
from db.session import get_session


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

    db_session = providers.Factory(get_session)

    repositories = providers.Singleton(
        init_repositories,
        session=db_session
    )

    infra_clients = providers.Resource(
        init_infra_clients,
    )

    kafka_components = providers.Resource(
        init_kafka_components,
        settings=config,
        callback=providers.Callable(
            lambda repo, conn_mgr: lambda event: process_kafka_message(event, repo, conn_mgr),
            repo=repositories.provided.chat,
            conn_mgr=infra_clients.provided.websocket,
        ),
    )

    services = providers.Singleton(
        init_services,
        chat_repository=repositories.provided.chat,
        producer=kafka_components.provided.producer,
        connection_manager=infra_clients.provided.websocket,
    )
