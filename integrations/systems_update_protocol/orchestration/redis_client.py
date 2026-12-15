from __future__ import annotations

import json
import logging
import threading
import time

from systems_update_protocol.engine.mutator import add_update_rule

logger = logging.getLogger(__name__)

try:
    import redis
    from redis.exceptions import ConnectionError as RedisConnectionError
    from redis.exceptions import RedisError
except ImportError:
    redis = None

class RedisRuleSync:
    """
    Synchronizes update rules across multiple nodes using Redis.
    Implemented with rigorous connection resilience, PubSub, and thread safety.
    """
    def __init__(self, host_port: str):
        self.r: redis.Redis | None = None
        self._pubsub: redis.client.PubSub | None = None
        self._thread: threading.Thread | None = None
        self._is_running = False
        
        if not redis:
            logger.critical("redis library not found. Distributed rule sync disabled.")
            return
            
        try:
            host, port = host_port.split(':')
            # Use connection pool with retry logic
            pool = redis.ConnectionPool(
                host=host, 
                port=int(port), 
                decode_responses=True,
                health_check_interval=30
            )
            self.r = redis.Redis(connection_pool=pool)
            logger.info(f"Redis client initialized. Target: {host}:{port}")
        except ValueError:
            logger.error(f"Invalid Redis connection string format: {host_port}. Expected host:port")
            self.r = None
        except Exception as e:
            logger.error(f"Failed to initialize Redis client: {e}", exc_info=True)
            self.r = None

    def start_sync(self) -> None:
        """Starts background synchronization logic."""
        if not self.r:
            return
            
        if self._is_running:
            return
            
        self._is_running = True
        
        try:
            # Initial state sync
            self._sync_rules()
            
            # Start PubSub listener thread
            self._thread = threading.Thread(target=self._pubsub_listener, daemon=True, name="RedisPubSub")
            self._thread.start()
            logger.info("Redis PubSub listener thread started.")
        except Exception as e:
            logger.error(f"Redis sync initialization failed: {e}", exc_info=True)
            self._is_running = False

    def _sync_rules(self) -> None:
        """Fetch all rules from central Redis safely."""
        try:
            rules = self.r.hgetall("systems_update:rules")
            if rules:
                logger.info(f"Synced {len(rules)} rules from Redis")
                for search, replace in rules.items():
                    add_update_rule(search, replace)
        except RedisError as e:
            logger.error(f"Redis operation failed during rule sync: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during Redis rule sync: {e}", exc_info=True)

    def _pubsub_listener(self) -> None:
        """Resilient background loop to listen for rule updates."""
        while self._is_running:
            try:
                if not self._pubsub:
                    self._pubsub = self.r.pubsub()
                    self._pubsub.subscribe(
                        "systems_update:rule:add", 
                        "systems_update:rule:remove"
                    )
                    
                for message in self._pubsub.listen():
                    if not self._is_running:
                        break
                        
                    if message['type'] == 'message':
                        channel = message['channel']
                        data = message['data']
                        logger.info(f"Redis Event [{channel}]: {data}")
                        try:
                            rule_data = json.loads(data)
                            if channel == "systems_update:rule:add":
                                add_update_rule(rule_data['search'], rule_data['replace'])
                        except (json.JSONDecodeError, KeyError) as parse_err:
                            logger.error(f"Failed to parse Redis event data: {parse_err}")
            except RedisConnectionError:
                logger.warning("Redis connection lost in PubSub loop. Retrying in 5 seconds...")
                time.sleep(5)
                self._pubsub = None # Force re-subscription
            except Exception as e:
                logger.error(f"Unexpected error in Redis PubSub listener: {e}", exc_info=True)
                time.sleep(2)

    def stop(self) -> None:
        """Gracefully stops Redis sync."""
        self._is_running = False
        try:
            if self._pubsub:
                self._pubsub.close()
        except Exception:
            pass
        if self._thread:
            self._thread.join(timeout=2.0)
