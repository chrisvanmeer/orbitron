#!/usr/bin/env python3
"""Small deterministic Galaxy V3 stub for the mirror integration workflow."""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


VERSIONS = {
    ("community", "general"): ["8.5.0", "8.6.0"],
    ("gluster", "gluster"): ["1.0.0", "1.1.0"],
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            return

        prefix = "/api/v3/plugin/ansible/content/published/collections/"
        if self.path.startswith(prefix + "index/") and self.path.endswith("/versions/"):
            parts = self.path[len(prefix + "index/") :].strip("/").split("/")
            if len(parts) == 3 and parts[2] == "versions":
                versions = VERSIONS.get((parts[0], parts[1]))
                if versions is not None:
                    body = json.dumps(
                        {
                            "links": {"next": None},
                            "data": [{"version": version} for version in versions],
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

        if self.path.startswith(prefix + "artifacts/") and self.path.endswith(".tar.gz"):
            artifact = self.path[len(prefix + "artifacts/") : -len(".tar.gz")]
            if artifact in {
                "community-general-8.5.0",
                "community-general-8.6.0",
                "gluster-gluster-1.0.0",
                "gluster-gluster-1.1.0",
            }:
                body = ("test artifact: " + artifact).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

        self.send_error(404)

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
