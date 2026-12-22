"""Puts one real watch event into the outbox of a fresh warehouse, before the server starts."""
import os

import duckdb

from src.kb.subscriptions import SubscriptionStore

auth = {"principal_id": "modulo", "scopes": {"knowledge:subscriptions:read", "knowledge:subscriptions:write", "namespace:research:read"}}
conn = duckdb.connect(os.environ["NOESIS_DB_PATH"])
store = SubscriptionStore(conn)
store.commit_watermark("research", 1)
watch = store.create({"namespace": "research", "query": {"operation": "search", "text": "harbour"},
                      "delivery": {"kind": "queue", "destination_ref": "suite"}}, "test-watch", **auth)
store.evaluate(watch["subscription_id"], 1, {"items": [{"id": "doc-1"}], "coverage": {"complete": True}}, **auth)
conn.close()
