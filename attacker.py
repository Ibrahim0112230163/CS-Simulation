import copy
import time

from crypto_utils import new_id


class AttackerSimulator:
    def __init__(self):
        self.captured = []

    def capture(self, request):
        cloned = copy.deepcopy(request)
        self.captured.append(cloned)
        return cloned

    def replay(self, request, delay_seconds=0, cross_session=False, tamper_token=False):
        copied = copy.deepcopy(request)
        if delay_seconds:
            copied["_replayed_at"] = request["timestamp"] + delay_seconds
        else:
            copied["_replayed_at"] = time.time()

        if cross_session:
            copied["session_id"] = new_id("attacker_sess")

        if tamper_token and copied.get("token"):
            copied["token"] = copied["token"][:-1] + ("0" if copied["token"][-1] != "0" else "1")

        return copied
