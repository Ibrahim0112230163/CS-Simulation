import hmac
import hashlib
import secrets


def new_secret(length=32):
    return secrets.token_bytes(length)


def new_id(prefix):
    return f"{prefix}_{secrets.token_hex(8)}"


def sign_message(secret, *parts):
    body = "|".join(str(part) for part in parts).encode("utf-8")
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify_signature(secret, signature, *parts):
    expected = sign_message(secret, *parts)
    return hmac.compare_digest(expected, signature)
