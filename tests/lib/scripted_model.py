"""An OpenAI-compatible model that does what the process says: first it runs inputs.argv with
workspace_exec, then it ends with the exit code. Stands in for a paid provider in tests."""
import http.server
import json


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        messages = body["messages"]
        if messages[-1]["role"] == "tool":
            delta = {"content": "exit code " + str(json.loads(messages[-1]["content"]).get("exit_code"))}
        else:
            argv = json.loads(next(m["content"] for m in messages if m["role"] == "user"))["inputs"]["argv"]
            delta = {"tool_calls": [{"index": 0, "id": "1", "type": "function", "function": {
                "name": "workspace_exec", "arguments": json.dumps({"argv": argv, "timeout_s": 300})}}]}
        usage = {"prompt_tokens": 100, "completion_tokens": 1, "prompt_tokens_details": {"cached_tokens": 90}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for chunk in ({"choices": [{"index": 0, "delta": delta}]}, {"choices": [], "usage": usage}):
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8001), Handler).serve_forever()
