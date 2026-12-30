#!/usr/bin/env python3
"""CLI utility to inspect / register / delete MAX Bot webhooks."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings
from app.main import DEFAULT_UPDATE_TYPES
from app.max_client import MaxBotClient


async def _run(action: str) -> None:
    cfg = Settings.from_env()
    if not cfg.max_bot_token:
        print("ERROR: MAX_BOT_TOKEN is not set in environment.", file=sys.stderr)
        sys.exit(1)

    client = MaxBotClient(
        token=cfg.max_bot_token,
        base_url=cfg.max_api_base_url,
        ca_bundle_path=cfg.ca_bundle_path,
    )
    try:
        if action == "me":
            print(json.dumps(await client.get_me(), ensure_ascii=False, indent=2))
        elif action == "list":
            print(json.dumps(await client.get_subscriptions(), ensure_ascii=False, indent=2))
        elif action == "set":
            if not cfg.max_webhook_url:
                print("ERROR: WEBHOOK_BASE_URL is not set.", file=sys.stderr)
                sys.exit(1)
            res = await client.subscribe_webhook(cfg.max_webhook_url, DEFAULT_UPDATE_TYPES, cfg.max_webhook_secret)
            print("Webhook registered:", json.dumps(res, ensure_ascii=False, indent=2))
        elif action == "delete":
            if not cfg.max_webhook_url:
                print("ERROR: WEBHOOK_BASE_URL is not set.", file=sys.stderr)
                sys.exit(1)
            res = await client.delete_subscription(cfg.max_webhook_url)
            print("Webhook deleted:", json.dumps(res, ensure_ascii=False, indent=2))
    finally:
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="MAXGuard webhook CLI")
    parser.add_argument("action", choices=["me", "list", "set", "delete"])
    args = parser.parse_args()
    asyncio.run(_run(args.action))


if __name__ == "__main__":
    main()
