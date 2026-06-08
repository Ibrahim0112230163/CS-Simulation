import csv
import random
import statistics
import time
import tracemalloc
from pathlib import Path

from attacker import AttackerSimulator
from client_sepp import ClientSEPP
from crypto_utils import new_secret
from server_sepp import ServerSEPP


MODES = {
    "baseline": {
        "label": "Standard TLS 1.3 0-RTT",
        "description": "Early data is accepted without replay-specific state.",
        "base_latency_ms": 2.1,
    },
    "nonce_timestamp": {
        "label": "0-RTT with Nonce + Timestamp",
        "description": "The server rejects reused nonces and stale early data.",
        "base_latency_ms": 2.8,
    },
    "token": {
        "label": "0-RTT with Nonce + Timestamp + Session-Bound Token",
        "description": "Requests also carry a token bound to the TLS session and early data.",
        "base_latency_ms": 3.4,
    },
}


def run_mode(
    mode,
    request_count=100,
    replay_attempts_per_request=1,
    timestamp_window=30,
    replay_delay_seconds=0,
    cross_session_percent=0,
    tamper_percent=0,
    latency_jitter_percent=10,
):
    shared_secret = new_secret()
    token_secret = new_secret()
    server = ServerSEPP(shared_secret, token_secret, mode, timestamp_window)
    attacker = AttackerSimulator()
    events = []

    tracemalloc.start()
    wall_started = time.perf_counter()

    replay_attempts = 0
    replay_accepted = 0
    replay_rejected = 0
    original_accepted = 0
    attack_profile = {
        "normal_replays": 0,
        "delayed_replays": 0,
        "cross_session_replays": 0,
        "tampered_replays": 0,
    }

    for index in range(request_count):
        client = ClientSEPP(f"client_{index % 8}", shared_secret, server)
        payload = f"N32f settlement authorization #{index + 1}"
        request = client.create_early_data(payload, mode)

        original = server.verify_early_data(request)
        if original["accepted"]:
            original_accepted += 1

        if len(events) < 18:
            events.append(
                {
                    "phase": "original 0-RTT",
                    "mode": mode,
                    "accepted": original["accepted"],
                    "reason": original["reason"],
                    "session": request["session_id"],
                    "nonce": request["nonce"],
                }
            )

        captured = attacker.capture(request)
        for replay_index in range(replay_attempts_per_request):
            replay_attempts += 1
            cross_session = random.random() < (cross_session_percent / 100)
            tamper_token = mode == "token" and random.random() < (tamper_percent / 100)
            delay = random.uniform(0, replay_delay_seconds) if replay_delay_seconds else 0

            if delay:
                attack_profile["delayed_replays"] += 1
            if cross_session:
                attack_profile["cross_session_replays"] += 1
            if tamper_token:
                attack_profile["tampered_replays"] += 1
            if not delay and not cross_session and not tamper_token:
                attack_profile["normal_replays"] += 1

            replay = attacker.replay(
                captured,
                delay_seconds=delay,
                cross_session=cross_session,
                tamper_token=tamper_token,
            )
            result = server.verify_early_data(replay, now=replay["_replayed_at"])

            if result["accepted"]:
                replay_accepted += 1
            else:
                replay_rejected += 1

            if len(events) < 18:
                events.append(
                    {
                        "phase": f"replay attempt {replay_index + 1}",
                        "mode": mode,
                        "accepted": result["accepted"],
                        "reason": result["reason"],
                        "attack": describe_attack(delay, cross_session, tamper_token),
                        "session": replay["session_id"],
                        "nonce": replay["nonce"],
                    }
                )

    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    processing = server.processing_times_ms or [0]
    avg_processing_ms = statistics.mean(processing)
    base_latency_ms = MODES[mode]["base_latency_ms"]
    jitter_factor = random.uniform(
        1 - latency_jitter_percent / 100,
        1 + latency_jitter_percent / 100,
    )
    avg_latency_ms = (base_latency_ms + avg_processing_ms) * jitter_factor
    replay_success_rate = (replay_accepted / replay_attempts * 100) if replay_attempts else 0
    replay_detection_rate = (replay_rejected / replay_attempts * 100) if replay_attempts else 0

    return {
        "mode": mode,
        "label": MODES[mode]["label"],
        "description": MODES[mode]["description"],
        "requests": request_count,
        "original_accepted": original_accepted,
        "replay_attempts": replay_attempts,
        "accepted_replays": replay_accepted,
        "rejected_replays": replay_rejected,
        "replay_success_rate": round(replay_success_rate, 2),
        "replay_detection_rate": round(replay_detection_rate, 2),
        "avg_latency_ms": round(avg_latency_ms, 3),
        "processing_overhead_ms": round(avg_processing_ms, 4),
        "memory_usage_kb": round(max(peak, server.memory_estimate_bytes()) / 1024, 2),
        "wall_time_ms": round((time.perf_counter() - wall_started) * 1000, 2),
        "attack_profile": attack_profile,
        "events": events,
    }


def describe_attack(delay, cross_session, tamper_token):
    labels = []
    if delay:
        labels.append(f"delayed {delay:.1f}s")
    if cross_session:
        labels.append("cross-session")
    if tamper_token:
        labels.append("token tamper")
    return ", ".join(labels) if labels else "exact replay"


def run_experiment(
    request_count=100,
    replay_attempts_per_request=1,
    timestamp_window=30,
    replay_delay_seconds=0,
    cross_session_percent=0,
    tamper_percent=0,
    latency_jitter_percent=10,
):
    request_count = max(1, min(int(request_count), 10000))
    replay_attempts_per_request = max(1, min(int(replay_attempts_per_request), 10))
    timestamp_window = max(1, min(int(timestamp_window), 300))
    replay_delay_seconds = max(0, min(float(replay_delay_seconds), 600))
    cross_session_percent = max(0, min(float(cross_session_percent), 100))
    tamper_percent = max(0, min(float(tamper_percent), 100))
    latency_jitter_percent = max(0, min(float(latency_jitter_percent), 50))

    results = [
        run_mode(
            mode,
            request_count,
            replay_attempts_per_request,
            timestamp_window,
            replay_delay_seconds,
            cross_session_percent,
            tamper_percent,
            latency_jitter_percent,
        )
        for mode in MODES
    ]
    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "settings": {
            "request_count": request_count,
            "replay_attempts_per_request": replay_attempts_per_request,
            "timestamp_window_seconds": timestamp_window,
            "max_replay_delay_seconds": replay_delay_seconds,
            "cross_session_percent": cross_session_percent,
            "tamper_percent": tamper_percent,
            "latency_jitter_percent": latency_jitter_percent,
        },
        "results": results,
    }


def write_csv(report, path="results.csv"):
    fieldnames = [
        "mode",
        "label",
        "requests",
        "original_accepted",
        "replay_attempts",
        "accepted_replays",
        "rejected_replays",
        "replay_success_rate",
        "replay_detection_rate",
        "avg_latency_ms",
        "processing_overhead_ms",
        "memory_usage_kb",
        "wall_time_ms",
    ]
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in report["results"]:
            writer.writerow({name: row[name] for name in fieldnames})


if __name__ == "__main__":
    report = run_experiment()
    write_csv(report)
    for item in report["results"]:
        print(item["label"])
        print(f"Replay Success Rate: {item['replay_success_rate']}%")
        print(f"Replay Detection Rate: {item['replay_detection_rate']}%")
        print(f"Average Latency: {item['avg_latency_ms']} ms")
        print()
