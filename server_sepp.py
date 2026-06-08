import sys
import time

from crypto_utils import sign_message, verify_signature


class ServerSEPP:
    def __init__(self, shared_secret, token_secret, mode, timestamp_window=30):
        self.shared_secret = shared_secret
        self.token_secret = token_secret
        self.mode = mode
        self.timestamp_window = timestamp_window
        self.used_nonces = set()
        self.used_tokens = set()
        self.accepted = 0
        self.rejected = 0
        self.processing_times_ms = []

    def issue_session_token(self, session_id, nonce, timestamp, payload):
        return sign_message(
            self.token_secret,
            session_id,
            nonce,
            f"{timestamp:.6f}",
            payload,
        )

    def verify_early_data(self, request, now=None):
        started = time.perf_counter()
        now = now if now is not None else time.time()
        accepted = False
        reason = "accepted"

        try:
            if self.mode in {"nonce_timestamp", "token"}:
                age = now - request["timestamp"]
                if age > self.timestamp_window or age < -2:
                    reason = "expired timestamp"
                    return self._finish(started, False, reason)

                if self.mode == "nonce_timestamp" and request["nonce"] in self.used_nonces:
                    reason = "reused nonce"
                    return self._finish(started, False, reason)

            valid_mac = verify_signature(
                self.shared_secret,
                request["mac"],
                request["client_id"],
                request["session_id"],
                request["nonce"],
                f"{request['timestamp']:.6f}",
                request["payload"],
                request.get("token") or "",
            )
            if not valid_mac:
                reason = "invalid message authentication"
                return self._finish(started, False, reason)

            if self.mode == "token":
                expected = self.issue_session_token(
                    request["session_id"],
                    request["nonce"],
                    request["timestamp"],
                    request["payload"],
                )
                token = request.get("token")
                if token != expected:
                    reason = "token not bound to session"
                    return self._finish(started, False, reason)
                if token in self.used_tokens:
                    reason = "reused session-bound token"
                    return self._finish(started, False, reason)
                self.used_tokens.add(token)

            if self.mode in {"nonce_timestamp", "token"}:
                self.used_nonces.add(request["nonce"])

            accepted = True
            return self._finish(started, accepted, reason)
        except KeyError as exc:
            return self._finish(started, False, f"missing field: {exc.args[0]}")

    def _finish(self, started, accepted, reason):
        elapsed = (time.perf_counter() - started) * 1000
        self.processing_times_ms.append(elapsed)
        if accepted:
            self.accepted += 1
        else:
            self.rejected += 1
        return {
            "accepted": accepted,
            "reason": reason,
            "processing_ms": elapsed,
        }

    def memory_estimate_bytes(self):
        return (
            sys.getsizeof(self.used_nonces)
            + sum(sys.getsizeof(item) for item in self.used_nonces)
            + sys.getsizeof(self.used_tokens)
            + sum(sys.getsizeof(item) for item in self.used_tokens)
        )
