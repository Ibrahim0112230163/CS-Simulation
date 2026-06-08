import json
import socket
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from simulation import run_experiment, write_csv


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"


class TLSReplayDashboard(SimpleHTTPRequestHandler):
    def translate_path(self, path):
        parsed = urlparse(path)
        if parsed.path == "/":
            return str(WEB_ROOT / "index.html")
        return str(WEB_ROOT / parsed.path.lstrip("/"))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/run":
            self.handle_run(parsed.query)
            return
        super().do_GET()

    def handle_run(self, query):
        params = parse_qs(query)
        report = run_experiment(
            request_count=params.get("requests", ["100"])[0],
            replay_attempts_per_request=params.get("replays", ["1"])[0],
            timestamp_window=params.get("window", ["30"])[0],
            replay_delay_seconds=params.get("delay", ["0"])[0],
            cross_session_percent=params.get("crossSession", ["0"])[0],
            tamper_percent=params.get("tamper", ["0"])[0],
            latency_jitter_percent=params.get("jitter", ["10"])[0],
        )
        write_csv(report, ROOT / "results.csv")
        body = json.dumps(report).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    host = "127.0.0.1"
    port = find_open_port(host, 8000)
    server = ThreadingHTTPServer((host, port), TLSReplayDashboard)
    print(f"TLS 1.3 0-RTT SEPP simulation running at http://{host}:{port}")
    server.serve_forever()


def find_open_port(host, start):
    for port in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex((host, port)) != 0:
                return port
    raise RuntimeError("No open local port found")


if __name__ == "__main__":
    main()
