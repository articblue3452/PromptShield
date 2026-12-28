
import hashlib
import hmac
import json


def create_hmac(event_data: dict, secret_key: bytes) -> str:
    """
    Generate an HMAC-SHA256 authentication code
    for an audit event.
    """

    if not isinstance(secret_key, bytes) or len(secret_key) < 32:
        raise ValueError("Secret key must contain at least 32 bytes.")

    # Create a copy so the original event isn't modified.
    data = dict(event_data)

    # HMAC must not include its own value.
    data.pop("hmac", None)

    canonical_data = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    )

    return hmac.new(
        secret_key,
        canonical_data.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_hmac(
    event_data: dict,
    secret_key: bytes,
    expected_hmac: str
) -> bool:
    """
    Verify an audit event's HMAC.
    """

    calculated_hmac = create_hmac(event_data, secret_key)

    return hmac.compare_digest(
        calculated_hmac,
        expected_hmac
    )
