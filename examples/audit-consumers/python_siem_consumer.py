#!/usr/bin/env python3
"""
Example external SIEM consumer for rCIAM audit events over Valkey Streams.

Prerequisites:
    pip install valkey requests

Environment variables:
    VALKEY_URL        (default: redis://127.0.0.1:6379)
    AUDIT_STREAM_KEY  (default: rciam:audit:events)
    CONSUMER_GROUP    (default: siem-external)
    CONSUMER_NAME     (default: siem-consumer-1)
    SIEM_WEBHOOK_URL  (optional: if unset, prints events to stdout)
"""

import json
import os
import signal
import sys
import time
import valkey  # or `import redis as valkey`

VALKEY_URL = os.getenv("VALKEY_URL", "redis://127.0.0.1:6379")
STREAM_KEY = os.getenv("AUDIT_STREAM_KEY", "rciam:audit:events")
GROUP_NAME = os.getenv("CONSUMER_GROUP", "siem-external")
CONSUMER_NAME = os.getenv("CONSUMER_NAME", "siem-consumer-1")
SIEM_WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL")

running = True


def handle_signal(_signum, _frame):
    global running
    running = False


signal.signal(signal.SIGINT, handle_signal)
signal.signal(signal.SIGTERM, handle_signal)


def ensure_consumer_group(client: valkey.Valkey) -> None:
    try:
        # Start reading from new messages ("$") or "0" to replay existing stream history.
        client.xgroup_create(STREAM_KEY, GROUP_NAME, id="$", mkstream=True)
    except valkey.exceptions.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def forward_to_siem(event: dict) -> None:
    if SIEM_WEBHOOK_URL:
        import requests

        resp = requests.post(SIEM_WEBHOOK_URL, json=event, timeout=5)
        resp.raise_for_status()
    else:
        print(
            json.dumps(
                {
                    "sequence": event.get("sequence"),
                    "event_type": event.get("event_type"),
                    "outcome": event.get("outcome"),
                    "tenant": event.get("tenant"),
                    "correlation": event.get("correlation"),
                    "details": event.get("details"),
                }
            ),
            flush=True,
        )


def main() -> int:
    client = valkey.Valkey.from_url(VALKEY_URL, decode_responses=True)
    ensure_consumer_group(client)

    print(
        f"Listening on stream={STREAM_KEY} group={GROUP_NAME} consumer={CONSUMER_NAME}",
        file=sys.stderr,
    )

    while running:
        try:
            batches = client.xreadgroup(
                GROUP_NAME,
                CONSUMER_NAME,
                streams={STREAM_KEY: ">"},
                count=50,
                block=2000,
            )
            if not batches:
                continue

            for _stream, entries in batches:
                for entry_id, fields in entries:
                    raw_payload = fields.get("payload")
                    if not raw_payload:
                        client.xack(STREAM_KEY, GROUP_NAME, entry_id)
                        continue

                    event = json.loads(raw_payload)
                    forward_to_siem(event)
                    client.xack(STREAM_KEY, GROUP_NAME, entry_id)
        except Exception as exc:
            print(f"Consumer error: {exc}", file=sys.stderr)
            time.sleep(1)

    return 0


if __name__ == "__main__":
    sys.exit(main())

