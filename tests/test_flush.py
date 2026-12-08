"""flush() must wait for the request the worker is still sending."""
import http.server
import re
import subprocess
import sys
import threading
import time

DELAY = 1.0
probe = sys.argv[1]
answered = []


class Slow(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        time.sleep(DELAY)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
        answered.append(time.monotonic())

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
threading.Thread(target=server.serve_forever, daemon=True).start()
out = subprocess.run([probe, f"http://127.0.0.1:{server.server_address[1]}"],
                     capture_output=True, text=True, timeout=30)
server.shutdown()
print(out.stdout)
# curl prints the response body to stdout without a newline.
found = re.search(r"flush_ms=(\d+)", out.stdout)
assert out.returncode == 0 and found, out.stderr
ms = int(found.group(1))
assert ms >= DELAY * 1000 * 0.8, f"flush returned after {ms} ms, before the {DELAY}s request finished"
assert answered, "server never answered"
print("ok")
