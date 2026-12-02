#!/usr/bin/env python3
"""A throwaway webhook receiver for the sink check: it saves the last POST's
body and the two Seamline headers under a directory. Test use only."""
import http.server
import os
import sys

ROOT = sys.argv[1]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with open(os.path.join(ROOT, "body.json"), "wb") as f:
            f.write(body)
        with open(os.path.join(ROOT, "timestamp"), "w") as f:
            f.write(self.headers.get("X-Seamline-Timestamp", ""))
        with open(os.path.join(ROOT, "signature"), "w") as f:
            f.write(self.headers.get("X-Seamline-Signature", ""))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler).serve_forever()
