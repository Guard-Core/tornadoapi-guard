import logging

from guard_core.core.events._handler_stop_bound import (
    DEFAULT_HANDLER_STOP_SECONDS,
    HANDLER_STOP_MARGIN_SECONDS,
)
from guard_core.core.initialization import HandlerInitializer
from guard_core.models import SecurityConfig

# The engine's own bound of an agent stop: guard-agent's default for the seconds its
# stop() spends on the last flush, and what the rest of the stop (cancelling its
# loops, closing its transport) may take beyond that flush.
_DEFAULT_AGENT_STOP_SECONDS = DEFAULT_HANDLER_STOP_SECONDS
AGENT_STOP_MARGIN_SECONDS = HANDLER_STOP_MARGIN_SECONDS


async def stop_agent_within_its_deadline(
    initializer: HandlerInitializer, config: SecurityConfig, logger: logging.Logger
) -> None:
    """Flush and stop the agent, once: the engine's stop is a no-op when the agent
    is already stopped. The engine bounds each handler's stop by that handler's own
    `stop_timeout`, or by `agent_stop_timeout` for a handler with none, plus a margin;
    a stop that outlasts it is abandoned so the host's shutdown goes on, and the
    overrun is logged here."""
    overruns = await initializer.shutdown_agent_integrations(
        report_overruns=False,
        fallback_seconds=config.agent_stop_timeout or _DEFAULT_AGENT_STOP_SECONDS,
    )
    for overrun in overruns:
        logger.warning(
            "The guard agent did not finish stopping within %.1f s at shutdown: "
            "the events it still held are dropped",
            overrun.seconds,
        )
