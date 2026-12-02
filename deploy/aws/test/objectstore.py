#!/usr/bin/env python3
"""A throwaway object store for the task-layout check: GET and PUT files
under a directory. It stands in for S3 presigned URLs. Test use only."""
import http.server
import os
import sys

ROOT = sys.argv[1]


class Handler(http.server.BaseHTTPRequestHandler):
    def _path(self):
        return os.path.join(ROOT, self.path.split("?")[0].lstrip("/"))

    def do_GET(self):
        try:
            with open(self._path(), "rb") as f:
                body = f.read()
        except OSError:
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        os.makedirs(os.path.dirname(self._path()), exist_ok=True)
        with open(self._path(), "wb") as f:
            f.write(body)
        self.send_response(200)
        self.end_headers()


http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[2])), Handler).serve_forever()
