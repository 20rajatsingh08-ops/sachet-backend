"""Registry mapping IntegrationPlatform values to registered connector instances/classes."""

from __future__ import annotations

from app.integrations.connectors.base import BaseIntegrationConnector
from app.integrations.connectors.schemas import IntegrationPlatform

CONNECTOR_REGISTRY: dict[
    IntegrationPlatform,
    BaseIntegrationConnector | type[BaseIntegrationConnector],
] = {}


def register_connector(
    platform: IntegrationPlatform,
    connector: BaseIntegrationConnector | type[BaseIntegrationConnector],
) -> None:
    CONNECTOR_REGISTRY[platform] = connector


def get_connector(
    platform: IntegrationPlatform | str,
) -> BaseIntegrationConnector:
    key = (
        platform
        if isinstance(platform, IntegrationPlatform)
        else IntegrationPlatform(str(platform).lower().strip())
    )
    entry = CONNECTOR_REGISTRY.get(key)
    if entry is None:
        raise KeyError(f"No connector registered for platform '{key.value}'.")
    if isinstance(entry, type):
        return entry()
    return entry
