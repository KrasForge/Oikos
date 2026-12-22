"""Puts one document into the domain "news" of a fresh warehouse, before the server starts.

With Noesis' own functions. The second one is part of the maintenance worker, which does not run in
the cluster yet: without it an ingested document belongs to no domain.
"""
import time

from src.database.local_analytics_connector import close_shared_connection, locked_connection
from src.ingestion.document_store import DocumentStore
from src.kb.membership import run_membership_pass
from src.kb.registry import load_registry

with locked_connection() as conn:
    DocumentStore(conn).upsert([{
        "document_id": "harbour-1", "source_type": "news", "title": "Harbour", "content": "private-marker: the harbour opened.",
        "language": "en", "ingested_at": int(time.time() * 1000), "metadata": {"tags": ["news"]}}])
    print(run_membership_pass(conn, load_registry()))
close_shared_connection()
