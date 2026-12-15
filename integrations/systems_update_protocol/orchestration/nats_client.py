from __future__ import annotations

import asyncio
import json
import logging
import threading

from systems_update_protocol.engine.mutator import add_update_rule

logger = logging.getLogger(__name__)

try:
    import nats
    from nats.aio.client import Client as NATS
    from nats.errors import ConnectionClosedError, NoServersError, TimeoutError
except ImportError:
    nats = None
    NATS = None

class NATSClient:
    """
    Real-time event distribution for multi-node Systems Update Protocol deployments.
    Implemented with rigorous connection resilience and lifecycle management.
    """
    def __init__(self, server_url: str, node_id: str):
        self.server_url = server_url
        self.node_id = node_id
        self.nc: NATS | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._is_running = False

    def start(self) -> None:
        if not nats:
            logger.critical("nats-py library not found. Distributed event bus disabled.")
            return
            
        if self._is_running:
            return
            
        self._is_running = True
        
        def run_loop():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(self._async_start())
                self._loop.run_forever()
            except Exception as e:
                logger.error(f"NATS loop crashed: {e}", exc_info=True)
            finally:
                self._loop.close()
            
        self._thread = threading.Thread(target=run_loop, daemon=True, name="NATSClient")
        self._thread.start()

    async def _async_start(self) -> None:
        """Handles connection, retries, and subscriptions asynchronously."""
        try:
            self.nc = nats.NATS()
            
            async def error_cb(e):
                logger.error(f"NATS Async Error: {e}")
                
            async def closed_cb():
                logger.warning("NATS Connection closed.")
                
            async def reconnected_cb():
                logger.info(f"NATS Reconnected to {self.nc.connected_url.netloc}")

            await self.nc.connect(
                self.server_url,
                error_cb=error_cb,
                closed_cb=closed_cb,
                reconnected_cb=reconnected_cb,
                max_reconnect_attempts=-1, # Infinite retries
                reconnect_time_wait=2      # 2 seconds between retries
            )
            
            logger.info(f"Connected to NATS event bus at {self.server_url} (Node {self.node_id})")
            
            # Robust subscription handling
            async def message_handler(msg):
                try:
                    subject = msg.subject
                    data = msg.data.decode('utf-8', errors='replace')
                    logger.info(f"NATS [{self.node_id}] Received '{subject}': {data}")
                    
                    try:
                        rule_data = json.loads(data)
                        if subject == "systems_update.rule":
                            add_update_rule(rule_data['search'], rule_data['replace'])
                    except (json.JSONDecodeError, KeyError) as parse_err:
                        logger.error(f"Failed to parse NATS message data: {parse_err}")
                except Exception as cb_err:
                    logger.error(f"Failed to process NATS message: {cb_err}", exc_info=True)

            await self.nc.subscribe("systems_update.rule", cb=message_handler)
            logger.debug("Subscribed to systems_update.rule")
            
        except (NoServersError, TimeoutError, ConnectionClosedError) as conn_err:
            logger.error(f"NATS connection error at {self.server_url}: {conn_err}")
        except Exception as e:
            logger.error(f"NATS connection initialization failed: {e}", exc_info=True)

    def stop(self) -> None:
        """Graceful shutdown of NATS connection."""
        self._is_running = False
        if self._loop and self.nc:
            async def _close():
                try:
                    await self.nc.drain()
                except Exception as e:
                    logger.error(f"Error draining NATS connection: {e}")
            
            asyncio.run_coroutine_threadsafe(_close(), self._loop)
            self._loop.call_soon_threadsafe(self._loop.stop)
