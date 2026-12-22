"""Multilingual sentence embeddings for Modulo (cross-lingual feed deduplication).

A tiny HTTP service on loopback next to the backend. POST /embed with {"texts": [...]} returns
{"model": ..., "dimensions": 384, "vectors": [<base64 little-endian float32>, ...]} with L2-normalised
vectors, so a dot product is the cosine similarity. GET /health answers once the model is loaded.

Model: sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2 (50+ languages, Apache-2.0),
loaded from HF_HOME; no text leaves the host.
"""
import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL_NAME = os.environ.get("MODULO_EMBED_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2")
HOST = os.environ.get("MODULO_EMBED_HOST", "127.0.0.1")
PORT = int(os.environ.get("MODULO_EMBED_PORT", "8110"))
MAX_TEXTS = 512
MAX_CHARS = 2000

_model = None
_lock = threading.RLock()  # model() is called while encoding holds it


def model():
    global _model
    if _model is None:
        with _lock:
            if _model is None:
                from sentence_transformers import SentenceTransformer
                import torch
                torch.set_num_threads(max(1, int(os.environ.get("MODULO_EMBED_THREADS", "2"))))
                _model = SentenceTransformer(MODEL_NAME, device="cpu")
    return _model


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send(200 if _model is not None else 503, {"model": MODEL_NAME, "ready": _model is not None})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/embed":
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 4 * 1024 * 1024:
                return self._send(413, {"error": "too large"})
            texts = json.loads(self.rfile.read(length) or b"{}").get("texts")
            if not isinstance(texts, list) or len(texts) > MAX_TEXTS or not all(isinstance(t, str) for t in texts):
                return self._send(400, {"error": f"texts must be a list of at most {MAX_TEXTS} strings"})
            texts = [t[:MAX_CHARS] for t in texts]
            with _lock:
                vectors = model().encode(texts, normalize_embeddings=True, batch_size=64, convert_to_numpy=True) if texts else []
            encoded = [base64.b64encode(v.astype("<f4").tobytes()).decode() for v in vectors]
            self._send(200, {"model": MODEL_NAME, "dimensions": int(len(vectors[0])) if len(vectors) else 0, "vectors": encoded})
        except Exception as error:  # noqa: BLE001 - the caller falls back to lexical matching
            self._send(500, {"error": type(error).__name__})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=model, daemon=True).start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
