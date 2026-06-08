# TLS 1.3 0-RTT Replay Attack Prevention in SEPP

This project is a practical simulation of TLS 1.3 0-RTT replay behavior in a SEPP-style environment.

It compares three approaches:

1. Standard TLS 1.3 0-RTT
2. TLS 1.3 0-RTT with nonce and timestamp validation
3. TLS 1.3 0-RTT with nonce, timestamp, and session-bound token validation

## Run

```powershell
python app.py
```

Then open:

```text
http://127.0.0.1:8000
```

The web dashboard runs the simulation through `/api/run` and writes the latest comparison to `results.csv`.

The dashboard is dynamic. You can change:

- Request count
- Replay attempts per request
- Timestamp validity window
- Maximum replay delay
- Cross-session replay mutation percentage
- Token tampering percentage
- Latency jitter

## Practical Meaning

This is a logical protocol simulation, not a custom implementation of the real TLS 1.3 wire protocol.

It is practical for demonstrating and measuring replay-risk behavior:

- A valid 0-RTT request can be captured and replayed.
- A baseline 0-RTT server cannot identify exact replayed early data.
- Nonce storage detects duplicate early-data requests.
- Timestamp validation rejects stale replay attempts.
- Session-bound tokens reject reused or modified token-bound early data.
- The comparison shows the security benefit and extra processing/latency cost of each defense.

It does not replace packet-level testing with OpenSSL, Wireshark, or a real SEPP deployment.

## Command-Line Simulation

```powershell
python simulation.py
```

## Files

- `client_sepp.py`: creates simulated TLS 1.3 0-RTT early-data requests
- `server_sepp.py`: verifies requests under each replay-prevention mode
- `attacker.py`: captures and replays early data
- `crypto_utils.py`: HMAC helpers for message authentication and token binding
- `simulation.py`: experiment runner and CSV writer
- `app.py`: local web server and JSON API
- `web/`: dashboard frontend
