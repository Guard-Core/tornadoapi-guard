import asyncio
import logging

from guard_core.core.initialization import HandlerInitializer
from guard_core.models import SecurityConfig

# guard-agent's own default for the seconds its stop() spends on the last flush.
_DEFAULT_AGENT_STOP_SECONDS = 5.0
# What the rest of the agent's stop (cancelling its loops, closing its transport) may
# take beyond that flush.
AGENT_STOP_MARGIN_SECONDS = 1.0


async def stop_agent_within_its_deadline(
    initializer: HandlerInitializer, config: SecurityConfig, logger: logging.Logger
) -> None:
    """Flush and stop the agent, once: the engine's stop is a no-op when the agent
    is already stopped. A stop that outlasts `agent_stop_timeout` plus a margin is
    abandoned so the host's shutdown goes on."""
    deadline = (
        config.agent_stop_timeout or _DEFAULT_AGENT_STOP_SECONDS
    ) + AGENT_STOP_MARGIN_SECONDS
    try:
        await asyncio.wait_for(initializer.shutdown_agent_integrations(), deadline)
    except asyncio.TimeoutError:
        logger.warning(
            "The guard agent did not finish stopping within %.1f s at shutdown: "
            "the events it still held are dropped",
            deadline,
        )
