#!/usr/bin/env python3
"""
Systems Update Protocol v8.0 – Full Implementation
"""
import argparse
import logging
import os
import signal
import sys
import threading
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Ensure system dist-packages and user site packages are accessible in venv
for p in ["/usr/lib/python3/dist-packages", "/home/jg/.local/lib/python3.12/site-packages"]:
    if p not in sys.path and os.path.isdir(p):
        sys.path.append(p)

from systems_update_protocol.analyzer.pattern_miner import analyzer
from systems_update_protocol.analyzer.protocol_verifier import VerificationEngine
from systems_update_protocol.dashboard.app import start_flask
from systems_update_protocol.engine.packet_handler import start_nfqueue
from systems_update_protocol.orchestration.nats_client import NATSClient
from systems_update_protocol.orchestration.redis_client import RedisRuleSync


def signal_handler(sig, frame):
    logging.info("Shutting down Systems Update Protocol...")
    os._exit(0)

def main():
    signal.signal(signal.SIGINT, signal_handler)
    
    parser = argparse.ArgumentParser(description="Systems Update Protocol v8.0")
    parser.add_argument("--ebpf", action="store_true", help="Enable eBPF fast-path")
    parser.add_argument("--analyze", dest="analyze", action="store_true", help="Enable protocol traffic analysis")
    parser.add_argument("--redis", help="Redis host (e.g., localhost:6379)")
    parser.add_argument("--nats", help="NATS server (e.g., nats://localhost:4222)")
    parser.add_argument("--node-id", default="1", help="Node identifier for distributed clustering")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
    logging.info("Systems Update Protocol v8.0 starting...")

    # Start API Dashboard
    threading.Thread(target=start_flask, daemon=True).start()

    # Start Protocol Analysis & Verification
    if args.analyze:
        analyzer.start_sniffer()
        global verifier
        verifier = VerificationEngine()
        verifier.start()

    # Start Orchestration
    if args.redis:
        RedisRuleSync(args.redis).start_sync()
    if args.nats:
        NATSClient(args.nats, args.node_id).start()

    # Start Main Engine (Blocking)
    start_nfqueue(ebpf=args.ebpf)

if __name__ == "__main__":
    main()
