import time

from crypto_utils import new_id, sign_message


class ClientSEPP:
    def __init__(self, client_id, shared_secret, server=None):
        self.client_id = client_id
        self.shared_secret = shared_secret
        self.session_id = new_id("sess")
        self.server = server

    def create_early_data(self, payload, mode):
        timestamp = time.time()
        nonce = new_id("nonce")
        token = None

        if mode == "token":
            token = self.server.issue_session_token(
                session_id=self.session_id,
                nonce=nonce,
                timestamp=timestamp,
                payload=payload,
            )

        mac = sign_message(
            self.shared_secret,
            self.client_id,
            self.session_id,
            nonce,
            f"{timestamp:.6f}",
            payload,
            token or "",
        )

        return {
            "client_id": self.client_id,
            "session_id": self.session_id,
            "nonce": nonce,
            "timestamp": timestamp,
            "payload": payload,
            "token": token,
            "mac": mac,
        }
