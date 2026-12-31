
import os
import time
import json
import base64
import hashlib
import threading
import requests
import websocket
import signal
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from supabase import create_client


# ==========================================
# ENVIRONMENT CONFIGURATION
# ==========================================

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SECRET_KEY = os.environ["SUPABASE_SECRET_KEY"]
CREDENTIAL_ENCRYPTION_KEY = os.environ[
    "CREDENTIAL_ENCRYPTION_KEY"
]

EXN_DISCOVERY_BASE_URL = os.environ.get(
    "EXN_DISCOVERY_BASE_URL",
    "https://api.exness.com"
).rstrip("/")


# ==========================================
# INITIALIZE SERVICES
# ==========================================

supabase = create_client(
    SUPABASE_URL,
    SUPABASE_SECRET_KEY
)

fernet = Fernet(
    CREDENTIAL_ENCRYPTION_KEY.encode()
)

active_accounts = {}
active_lock = threading.Lock()
access_point_cache = {}
access_point_lock = threading.Lock()
worker_shutdown_event = threading.Event()


# ==========================================
# DECRYPT SAVED CREDENTIALS
# ==========================================

def decrypt_credential(value):

    if not value or not isinstance(value, str):
        raise ValueError(
            "Invalid encrypted credential."
        )

    try:
        return fernet.decrypt(
            value.encode("utf-8")
        ).decode("utf-8")

    except Exception:
        raise ValueError(
            "Could not decrypt Exness credentials. "
            "Check the encryption key."
        )
def save_exness_event(user_id, account_id, event):

    if not isinstance(event, dict):
        return False

    event_type = event.get("event_type")

    if not event_type:
        return False

    canonical_event = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":")
    )

    event_hash = hashlib.sha256(
        canonical_event.encode("utf-8")
    ).hexdigest()

    event_record = {
        "user_id": user_id,
        "account_id": str(account_id),
        "operation_id": (
            str(event["operation_id"])
            if event.get("operation_id") is not None
            else None
        ),
        "event_type": str(event_type),
        "event_status": (
            str(event["status"])
            if event.get("status") is not None
            else None
        ),
        "event_time": event.get("event_time"),
        "event_data": event,
        "event_hash": event_hash
    }

    for attempt in range(1, 4):

        try:

            supabase.table(
                "exness_server_events"
            ).upsert(
                event_record,
                on_conflict="user_id,account_id,event_hash",
                ignore_duplicates=True
            ).execute()

            print(
                "[Exness Worker] Event saved or already recorded."
            )

            return True

        except Exception as error:

            print(
                f"[Exness Worker] Save attempt {attempt} failed:",
                type(error).__name__
            )

            if attempt < 3:
                time.sleep(2 * attempt)

    print(
        "[Exness Worker] Event could not be saved after 3 attempts."
    )

    return False

# ==========================================
# EXNESS SIGNING
# ==========================================

def exness_signed_headers(
    path,
    method,
    api_key,
    private_text,
    body=b"",
    idempotency_key=""
):
    private_text = private_text.strip()

    raw_key = bytes.fromhex(private_text)

    if len(raw_key) != 64:
        raise ValueError(
            "Invalid Exness private key length."
        )

    signing_key = Ed25519PrivateKey.from_private_bytes(
        raw_key[:32]
    )

    timestamp = int(time.time() * 1000)

    if isinstance(body, str):
        body = body.encode("utf-8")

    body_hash = base64.urlsafe_b64encode(
        hashlib.sha256(body).digest()
    ).decode().rstrip("=")

    payload = json.dumps(
        {
            "api_key": api_key,
            "idempotency_key": idempotency_key,
            "timestamp": timestamp,
            "sign_version": 1,
            "method": method.upper(),
            "path": path,
            "body_hash": body_hash
        },
        separators=(",", ":")
    ).encode("utf-8")

    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": idempotency_key,
        "EXN-TIMESTAMP": str(timestamp),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": base64.urlsafe_b64encode(
            payload
        ).decode().rstrip("="),
        "EXN-SIGN": base64.urlsafe_b64encode(
            signing_key.sign(payload)
        ).decode().rstrip("=")
    }


# ==========================================
# DISCOVER EXNESS ACCESS POINT
# ==========================================

def get_exness_access_point(account_id, api_key, private_key):

    path = (
        f"/v1/trading/access-point"
        f"?account_id={account_id}"
    )

    headers = exness_signed_headers(
        path=path,
        method="GET",
        api_key=api_key,
        private_text=private_key
    )

    headers["Accept"] = "application/json"
    headers["User-Agent"] = "AI-Forex-Trader-Worker/1.0"

    response = requests.get(
        EXN_DISCOVERY_BASE_URL + path,
        headers=headers,
        timeout=20,
        allow_redirects=False
    )

    if response.status_code != 200:
        raise RuntimeError(
            "Exness access-point discovery failed: "
            + str(response.status_code)
        )

    data = response.json()
    access_point = data.get("access_point")

    if not access_point:
        raise RuntimeError(
            "Exness did not return an access point."
        )

    return access_point.rstrip("/")

def validate_exness_access_point(access_point):

    parsed = urlparse(access_point)

    if parsed.scheme != "https":
        raise ValueError(
            "Exness access point must use HTTPS."
        )

    hostname = (parsed.hostname or "").lower()

    if not (
        hostname == "exness.com"
        or hostname.endswith(".exness.com")
    ):
        raise ValueError(
            "Untrusted Exness access-point hostname."
        )

    if parsed.username or parsed.password:
        raise ValueError(
            "Invalid access-point credentials."
        )

    if parsed.query or parsed.fragment:
        raise ValueError(
            "Unexpected access-point URL parameters."
        )

    return access_point.rstrip("/")
def get_cached_exness_access_point(
    user_id,
    account_id,
    api_key,
    private_key
):

    cache_key = (str(user_id), str(account_id))

    with access_point_lock:
        cached = access_point_cache.get(cache_key)

    if cached:
        return cached

    access_point = get_exness_access_point(
        account_id,
        api_key,
        private_key
    )

    access_point = validate_exness_access_point(
        access_point
    )

    with access_point_lock:
        access_point_cache[cache_key] = access_point

    return access_point
# ==========================================
# CONNECT TO EXNESS SERVER EVENTS
# ==========================================

def listen_to_exness(
    user_id,
    account_id,
    api_key,
    private_key,
    stop_event
):

    reconnect_delay = 5
    max_reconnect_delay = 60

    while not stop_event.is_set():

        connection = None

        try:

            access_point = get_cached_exness_access_point(
                user_id,
                account_id,
                api_key,
                private_key
            )

            path = (
                f"/v1/server-events/accounts/"
                f"{account_id}/ws/events"
            )

            headers = exness_signed_headers(
                path=path,
                method="GET",
                api_key=api_key,
                private_text=private_key
            )

            headers["User-Agent"] = (
                "AI-Forex-Trader-Worker/1.0"
            )

            if access_point.startswith("https://"):
                ws_host = "wss://" + access_point[8:]

            elif access_point.startswith("http://"):
                ws_host = "ws://" + access_point[7:]

            elif access_point.startswith(("wss://", "ws://")):
                ws_host = access_point

            else:
                raise ValueError(
                    "Invalid Exness access point."
                )

            ws_url = ws_host.rstrip("/") + path

            header_lines = [
                f"{key}: {value}"
                for key, value in headers.items()
            ]

            connection = websocket.create_connection(
                ws_url,
                header=header_lines,
                timeout=30
            )

            # Subscribe to transaction events
            connection.send(json.dumps({
                "id": str(time.time_ns()),
                "subscribe": {
                    "event": "transactions"
                }
            }))

            acknowledgement = json.loads(
                connection.recv()
            )

            if str(acknowledgement.get("code")) != "200":
                raise RuntimeError(
                    "Transaction subscription rejected."
                )

            print(
                "[Exness Worker] Transaction subscription accepted."
            )

            # Subscribe to account-state updates
            connection.send(json.dumps({
                "id": str(time.time_ns()),
                "subscribe": {
                    "event": "account_state"
                }
            }))

            account_acknowledgement = json.loads(
                connection.recv()
            )

            if str(account_acknowledgement.get("code")) != "200":
                raise RuntimeError(
                    "Account-state subscription rejected."
                )

            print(
                "[Exness Worker] Account-state subscription accepted."
            )

            reconnect_delay = 5

            while not stop_event.is_set():

                try:

                    message = connection.recv()

                    if not message:
                        raise RuntimeError(
                            "Exness connection closed."
                        )

                    event = json.loads(message)

                    save_success = save_exness_event(
                        user_id,
                        account_id,
                        event
                    )

                    if not save_success:
                        print(
                            "[Exness Worker] WARNING: Event was not saved. "
                            "Continuing to monitor."
                    )

                    event_type = event.get("event_type")

                    if event_type == "trading_state_snapshot":

                        print(
                            "[Exness Worker] Trading snapshot received."
                        )

                    elif event_type == "account_state":

                        print(
                            "[Exness Worker] Account-state update received."
                        )

                    elif event_type == "transaction_event":

                        print(
                            "[Exness Worker] Transaction event received."
                        )

                        print(
                            "Operation ID:",
                            event.get("operation_id")
                        )

                        print(
                            "Transaction status:",
                            event.get("status", "Not supplied")
                        )

                    else:

                        print(
                            "[Exness Worker] Event received:",
                            event_type
                        )

                except websocket.WebSocketTimeoutException:

                    connection.ping()

        except Exception as error:

            if not stop_event.is_set():

                print(
                    "[Exness Worker] Connection interrupted:",
                    type(error).__name__
                )

                print(
                    f"[Exness Worker] Reconnecting in {reconnect_delay} seconds."
                )

        finally:

            if connection is not None:

                try:
                    connection.close()

                except Exception:
                    pass

        if not stop_event.is_set():

            stop_event.wait(reconnect_delay)

            reconnect_delay = min(
                reconnect_delay * 2,
                max_reconnect_delay
            )


# ==========================================
# CONTINUOUS ACCOUNT LISTENER
# ==========================================

def account_listener(record, stop_event):

    user_id = record["user_id"]

    account_id = str(
        record["account_id"]
    ).strip().lstrip("#")

    retry_delay = 10
    max_retry_delay = 120

    print(
        "[Exness Worker] Account listener started."
    )

    while not stop_event.is_set():

        try:

            api_key = decrypt_credential(
                record["api_key_encrypted"]
            )

            private_key = decrypt_credential(
                record["private_key_encrypted"]
            )

            listen_to_exness(
                user_id,
                account_id,
                api_key,
                private_key,
                stop_event
            )

            retry_delay = 10

        except Exception as error:

            print(
                "[Exness Worker] Listener error:",
                type(error).__name__
            )

        if not stop_event.is_set():

            print(
                f"[Exness Worker] Reconnecting in {retry_delay} seconds."
            )

            stop_event.wait(retry_delay)

            retry_delay = min(
                retry_delay * 2,
                max_retry_delay
            )

    print(
        "[Exness Worker] Account listener stopped."
    )


# ==========================================
# LOAD ALL SAVED USER ACCOUNTS
# ==========================================


def load_saved_accounts():

    all_records = []
    page_size = 1000
    start = 0

    while True:

        result = supabase.table(
            "user_exness_credentials"
        ).select(
            "user_id, account_id, "
            "api_key_encrypted, private_key_encrypted"
        ).eq(
            "worker_enabled", True
        ).range(
            start,
            start + page_size - 1
        ).execute()

        records = result.data or []

        for record in records:

            account_id = str(
                record.get("account_id") or ""
            ).strip().lstrip("#")

            if not account_id.isdigit():
                print(
                    "[Exness Worker] Skipping invalid account ID."
                )
                continue

            if not record.get("api_key_encrypted"):
                print(
                    "[Exness Worker] Skipping account with missing API credential."
                )
                continue

            if not record.get("private_key_encrypted"):
                print(
                    "[Exness Worker] Skipping account with missing private credential."
                )
                continue

            record["account_id"] = account_id
            all_records.append(record)

        if len(records) < page_size:
            break

        start += page_size

    return all_records
    


# ==========================================
# START LISTENERS
# ==========================================
def handle_worker_shutdown(signum, frame):

    print(
        "[Exness Worker] Shutdown signal received."
    )

    worker_shutdown_event.set()

    with active_lock:

        for active_data in active_accounts.values():

            fingerprint, stop_event, thread = active_data

            stop_event.set()

    print(
        "[Exness Worker] Account listeners asked to stop."
    )
def main():

    signal.signal(
        signal.SIGINT,
        handle_worker_shutdown
    )

    signal.signal(
        signal.SIGTERM,
        handle_worker_shutdown
    )

    print(
        "[Exness Worker] Starting background service."
    )

    while not worker_shutdown_event.is_set():

        try:
            records = load_saved_accounts()

            current_accounts = {}

            for record in records:

                user_id = str(record["user_id"])

                account_id = str(
                    record["account_id"]
                ).strip().lstrip("#")

                account_key = (user_id, account_id)

                fingerprint = hashlib.sha256(
                    (
                        str(record["api_key_encrypted"])
                        + "|"
                        + str(record["private_key_encrypted"])
                    ).encode()
                ).hexdigest()

                current_accounts[account_key] = (
                    record,
                    fingerprint
                )

            with active_lock:

                # Stop listeners that are no longer authorised
                # or whose credentials have changed.
                for account_key, active_data in list(
                    active_accounts.items()
                ):

                    old_fingerprint, stop_event, thread = active_data

                    current_data = current_accounts.get(
                        account_key
                    )

                    if (
                        current_data is None
                        or current_data[1] != old_fingerprint
                    ):

                        stop_event.set()

                        with access_point_lock:
                            access_point_cache.pop(
                                account_key,
                                None
                            )

                    # Remove only after the listener has stopped.
                    if not thread.is_alive():
                        del active_accounts[account_key]

                # Start only accounts without an active listener.
                for account_key, account_data in current_accounts.items():

                    if account_key in active_accounts:
                        continue

                    record, fingerprint = account_data

                    stop_event = threading.Event()

                    thread = threading.Thread(
                        target=account_listener,
                        args=(record, stop_event),
                        daemon=True
                    )

                    active_accounts[account_key] = (
                        fingerprint,
                        stop_event,
                        thread
                    )

                    thread.start()

            print(
                "[Exness Worker] Account scan completed."
            )

        except Exception as error:

            print(
                "[Exness Worker] Account scan failed:",
                type(error).__name__
            )

        worker_shutdown_event.wait(60)
            print(
        "[Exness Worker] Waiting for account listeners to stop."
    )

    with active_lock:

        for account_key, active_data in list(
            active_accounts.items()
        ):

            fingerprint, stop_event, thread = active_data

            stop_event.set()

    for account_key, active_data in list(
        active_accounts.items()
    ):

        fingerprint, stop_event, thread = active_data

        thread.join(timeout=35)

        if thread.is_alive():
            print(
                "[Exness Worker] Listener is still shutting down."
            )
        else:
            print(
                "[Exness Worker] Listener stopped."
            )

    print(
        "[Exness Worker] Shutdown complete."
    )


if __name__ == "__main__":
    main()
