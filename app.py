from cryptography.fernet import Fernet
from decimal import Decimal
from zoneinfo import ZoneInfo
import streamlit as st
import pandas as pd
from datetime import datetime, timedelta, timezone
from streamlit_autorefresh import st_autorefresh
from supabase import create_client
import urllib.request
import json
import requests
import websocket
import base64
import hashlib
import re
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def exness_signed_headers(
    path,
    method="GET",
    body=b"",
    idempotency_key="",
    api_key=None,
    private_text=None
):
    if not api_key or not private_text:
        raise ValueError("User Exness credentials are required.")

    private_text = private_text.strip()

    raw_key = bytes.fromhex(private_text)

    if len(raw_key) != 64:
        raise ValueError("Invalid Exness private key length.")

    signing_key = Ed25519PrivateKey.from_private_bytes(
        raw_key[:32]
    )

    timestamp = int(time.time() * 1000)

    if isinstance(body, str):
        body = body.encode("utf-8")

    body_hash = base64.urlsafe_b64encode(
        hashlib.sha256(body).digest()
    ).decode().rstrip("=")

    payload = json.dumps({
        "api_key": api_key,
        "idempotency_key": idempotency_key,
        "timestamp": timestamp,
        "sign_version": 1,
        "method": method.upper(),
        "path": path,
        "body_hash": body_hash
    }, separators=(",", ":")).encode("utf-8")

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


def exness_get_request(host, path, account_id):
    credentials = get_exness_credentials(account_id)

    if not credentials:
        raise ValueError("No Exness credentials found for this account.")

    headers = exness_signed_headers(
        path,
        method="GET",
        body=b"",
        idempotency_key="",
        api_key=credentials["api_key"],
        private_text=credentials["private_key"]
    )

    headers["Accept"] = "application/json"
    headers["User-Agent"] = "AI-Forex-Trader/1.0"

    response = requests.get(
        host + path,
        headers=headers,
        timeout=15,
        allow_redirects=False
    )

    if response.status_code != 200:
        raise ValueError(
            f"Exness returned HTTP {response.status_code}: {response.text}"
        )

    return response.json()
    
def exness_get_operation_status(host, account_id, operation_id):
    account_id = str(account_id).strip().lstrip("#")
    operation_id = str(operation_id).strip()

    if not account_id.isdigit():
        raise ValueError("Invalid Exness account ID.")

    if not operation_id.isdigit():
        raise ValueError("Invalid Exness operation ID.")

    if len(operation_id) > 20:
        raise ValueError("Exness operation ID is too long.")

    path = (
        f"/v1/trading/accounts/{account_id}"
        f"/operations/{operation_id}"
    )

    return exness_get_request(
        host,
        path,
        account_id
    )


def exness_get_latest_tick(host, account_id, instrument, timeout=20):
    """Read one fresh bid/ask tick from Exness and surface API errors."""
    account_id = str(account_id).strip().lstrip("#")
    instrument = str(instrument).upper().strip()

    if not account_id.isdigit():
        raise ValueError("Invalid Exness account ID.")
    if not re.fullmatch(r"[A-Z0-9._-]{1,11}", instrument):
        raise ValueError("Invalid Exness instrument.")

    credentials = get_exness_credentials(account_id)
    if not credentials:
        raise ValueError("No Exness credentials found.")

    path = f"/v1/server-events/accounts/{account_id}/ws/ticks"
    headers = exness_signed_headers(
        path,
        method="GET",
        body=b"",
        idempotency_key="",
        api_key=credentials["api_key"],
        private_text=credentials["private_key"]
    )
    headers["User-Agent"] = "AI-Forex-Trader/1.0"

    if host.startswith("https://"):
        ws_host = "wss://" + host[len("https://"):]
    elif host.startswith("http://"):
        ws_host = "ws://" + host[len("http://"):]
    elif host.startswith(("wss://", "ws://")):
        ws_host = host
    else:
        raise ValueError("Invalid Exness access point.")

    connection = None
    try:
        connection = websocket.create_connection(
            ws_host.rstrip("/") + path,
            header=[f"{key}: {value}" for key, value in headers.items()],
            timeout=timeout,
            subprotocols=["exness-ws-protocol"]
        )
        connection.send(json.dumps({
            "id": exness_create_idempotency_key(),
            "subscribe": {
                "event": "ticks",
                "instruments": [instrument],
                "send-last-ticks-on-subscribe": True
            }
        }))

        deadline = time.monotonic() + timeout
        last_server_error = None
        while time.monotonic() < deadline:
            try:
                connection.settimeout(
                    min(2, max(0.2, deadline - time.monotonic()))
                )
                raw_message = connection.recv()
                message = json.loads(raw_message)
            except websocket.WebSocketTimeoutException:
                continue
            except json.JSONDecodeError:
                continue

            if not isinstance(message, dict):
                continue

            # Exness sends structured error messages on the WebSocket stream.
            # Code 200 is Exness' successful subscription acknowledgement.
            # Only structured error fields indicate a failed subscription.
            if message.get("error_message") or message.get("error"):
                error_name = (
                    message.get("error_message")
                    or message.get("error")
                    or "API error"
                )
                error_detail = message.get("description") or message.get("message") or ""
                raise ValueError(
                    f"Exness tick stream error (code {message.get('code', 'unknown')}): "
                    f"{error_name}. {error_detail}"
                )

            if message.get("code") == 200:
                # Subscription acknowledgement only; continue waiting for a price tick.
                continue

            # Ignore non-tick control messages; validate only actual tick payloads.
            if str(message.get("instrument", "")).upper() != instrument:
                continue
            if message.get("bid") is None or message.get("ask") is None:
                continue

            tick_timestamp = message.get("timestamp")
            if not isinstance(tick_timestamp, str) or not tick_timestamp.strip():
                continue
            try:
                parsed_tick_time = datetime.fromisoformat(
                    tick_timestamp.strip().replace("Z", "+00:00")
                )
                if parsed_tick_time.tzinfo is None:
                    continue
                tick_age = (
                    datetime.now(timezone.utc)
                    - parsed_tick_time.astimezone(timezone.utc)
                ).total_seconds()
            except (TypeError, ValueError):
                continue
            if tick_age < -5 or tick_age > 15:
                continue

            bid = Decimal(str(message["bid"]))
            ask = Decimal(str(message["ask"]))
            if not bid.is_finite() or not ask.is_finite() or bid <= 0 or ask < bid:
                raise ValueError("Exness returned an invalid market tick.")

            return {
                "instrument": instrument,
                "bid": format(bid, "f"),
                "ask": format(ask, "f"),
                "timestamp": tick_timestamp
            }

        if last_server_error:
            raise ValueError(last_server_error)
        raise ValueError(
            f"No current {instrument} price tick arrived from Exness "
            f"within {timeout} seconds. The subscription was accepted only "
            f"if Exness sent an acknowledgement; an acknowledgement alone "
            f"does not confirm that a price tick was delivered."
        )
    finally:
        if connection:
            connection.close()
def encrypt_exness_credential(value):
    key = st.secrets["CREDENTIAL_ENCRYPTION_KEY"]
    cipher = Fernet(key.encode())
    return cipher.encrypt(value.encode()).decode()


def decrypt_exness_credential(value):
    key = st.secrets["CREDENTIAL_ENCRYPTION_KEY"]
    cipher = Fernet(key.encode())
    return cipher.decrypt(value.encode()).decode()
    
def save_exness_credentials(account_id, api_key, private_key):
    if not all([account_id, api_key, private_key]):
        raise ValueError("All credential fields are required.")

    current_user = supabase.auth.get_user().user

    if not current_user:
        raise ValueError("You must be logged in.")

    user_id = current_user.id

    encrypted_api_key = encrypt_exness_credential(api_key)
    encrypted_private_key = encrypt_exness_credential(private_key)

    result = supabase.table("user_exness_credentials").upsert(
        {
            "user_id": user_id,
            "account_id": account_id,
            "api_key_encrypted": encrypted_api_key,
            "private_key_encrypted": encrypted_private_key
        },
        on_conflict="user_id,account_id"
    ).execute()

    return result
    
def get_exness_credentials(account_id):
    current_user = supabase.auth.get_user().user

    if not current_user:
        raise ValueError("You must be logged in.")

    account_id = str(account_id).strip().lstrip("#").strip()

    result = supabase.table("user_exness_credentials").select(
        "account_id, api_key_encrypted, private_key_encrypted"
    ).eq(
        "user_id", current_user.id
    ).execute()

    if not result.data:
        return None

    record = next(
        (
            item for item in result.data
            if str(item.get("account_id", "")).strip().lstrip("#").strip()
            == account_id
        ),
        None
    )

    if not record:
        return None

    return {
        "api_key": decrypt_exness_credential(
            record["api_key_encrypted"]
        ),
        "private_key": decrypt_exness_credential(
            record["private_key_encrypted"]
        )
    }


def test_credential_encryption():
    test_value = "TEST_ONLY_NOT_A_REAL_KEY"
    encrypted = encrypt_exness_credential(test_value)
    decrypted = decrypt_exness_credential(encrypted)

    return decrypted == test_value
    
    
def get_forex_rate(base, quote):
    try:
        url = f"https://api.frankfurter.dev/v2/rate/{base.lower()}/{quote.lower()}"

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "AI-Forex-Trader"}
        )

        with urllib.request.urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

        return data["rate"]

    except Exception:
        return None


def get_historical_prices(symbol, interval="1h", outputsize=50):
    try:
        api_key = st.secrets["TWELVE_DATA_API_KEY"]

        response = requests.get(
            "https://api.twelvedata.com/time_series",
            params={
                "symbol": symbol,
                "interval": interval,
                "outputsize": outputsize,
                "timezone": "UTC"
            },
            headers={
                "Authorization": f"apikey {api_key}"
            },
            timeout=20
        )

        response.raise_for_status()
        data = response.json()

        if not isinstance(data, dict):
            return None, "Invalid market data response."

        if "values" not in data:
            return None, data.get("message", "No price data returned.")

        if not isinstance(data["values"], list):
            return None, "Invalid price data format."

        if len(data["values"]) < 30:
            return None, "Not enough market data."

        # Check the timestamp of the latest price
        latest_time = data["values"][0].get("datetime")

        if not latest_time:
            return None, "Latest price timestamp is missing."

        exchange_timezone = data.get(
            "meta", {}
        ).get("exchange_timezone", "UTC")
        latest_datetime = datetime.strptime(
            latest_time, "%Y-%m-%d %H:%M:%S"
        ).replace(tzinfo=ZoneInfo(exchange_timezone))

        current_time = datetime.now(
            ZoneInfo("Africa/Lagos")
        )
        latest_lagos_time = latest_datetime.astimezone(
            ZoneInfo("Africa/Lagos")
        )

        age = current_time - latest_lagos_time

        if age.total_seconds() < -300:
            return None, "Market data timestamp is in the future."

        if age.total_seconds() > 7200:
            return None, "Market data is older than 2 hours. Trading analysis paused."

        # Validate all prices
        prices = []

        for item in reversed(data["values"]):
            try:
                price = float(item["close"])

                if price <= 0:
                    return None, "Invalid market price detected."

                prices.append(price)

            except (ValueError, TypeError, KeyError):
                return None, "Invalid price value received."

        if len(prices) < 30:
            return None, "Not enough valid market prices."

        return prices, None

    except Exception as e:
        return None, str(e)
        
        
        



def get_historical_atr(symbol, interval="1h", outputsize=50, period=14):
    """Calculate a fresh ATR from validated OHLC candles; read-only."""
    try:
        period = int(period)
        if period < 2 or outputsize < period + 2:
            return None, "Invalid ATR calculation settings."

        api_key = st.secrets["TWELVE_DATA_API_KEY"]
        response = requests.get(
            "https://api.twelvedata.com/time_series",
            params={
                "symbol": symbol,
                "interval": interval,
                "outputsize": outputsize,
                "timezone": "UTC"
            },
            headers={"Authorization": f"apikey {api_key}"},
            timeout=20
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("values"), list):
            message = data.get("message", "Invalid OHLC market data response.") if isinstance(data, dict) else "Invalid OHLC market data response."
            return None, message

        candles = data["values"]
        if len(candles) < period + 2:
            return None, "Not enough OHLC candles to calculate ATR."

        latest_time = candles[0].get("datetime")
        if not latest_time:
            return None, "Latest OHLC candle timestamp is missing."

        exchange_timezone = data.get("meta", {}).get("exchange_timezone", "UTC")
        latest_datetime = datetime.strptime(
            latest_time, "%Y-%m-%d %H:%M:%S"
        ).replace(tzinfo=ZoneInfo(exchange_timezone))
        age_seconds = (
            datetime.now(ZoneInfo("Africa/Lagos"))
            - latest_datetime.astimezone(ZoneInfo("Africa/Lagos"))
        ).total_seconds()
        if age_seconds < -300:
            return None, "OHLC candle timestamp is in the future."
        if age_seconds > 7200:
            return None, "OHLC market data is older than 2 hours."

        parsed = []
        for candle in reversed(candles):
            try:
                high = Decimal(str(candle["high"]))
                low = Decimal(str(candle["low"]))
                close = Decimal(str(candle["close"]))
            except (KeyError, ValueError, TypeError):
                return None, "Invalid OHLC candle received."
            if (
                not high.is_finite() or not low.is_finite()
                or not close.is_finite() or low <= 0
                or high < low or close <= 0
                or close < low or close > high
            ):
                return None, "OHLC candle contains invalid prices."
            parsed.append((high, low, close))

        true_ranges = []
        previous_close = None
        for high, low, close in parsed:
            if previous_close is None:
                true_range = high - low
            else:
                true_range = max(
                    high - low,
                    abs(high - previous_close),
                    abs(low - previous_close)
                )
            true_ranges.append(true_range)
            previous_close = close

        recent_ranges = true_ranges[-period:]
        if len(recent_ranges) != period:
            return None, "Not enough true-range values for ATR."
        atr = sum(recent_ranges, Decimal("0")) / Decimal(period)
        if not atr.is_finite() or atr <= 0:
            return None, "ATR calculation returned an invalid value."
        return atr, None
    except Exception as e:
        return None, str(e)


def get_lagos_now():
    return datetime.now(ZoneInfo("Africa/Lagos"))


def get_lagos_date():
    return get_lagos_now().date()


def calculate_profit_loss_usd(
    pair,
    direction,
    entry_price,
    exit_price,
    units
):
    entry_price = float(entry_price)
    exit_price = float(exit_price)
    units = float(units)

    if entry_price <= 0 or exit_price <= 0 or units <= 0:
        raise ValueError("Invalid trade price or trade size.")

    if direction == "BUY":
        profit_loss_quote = (exit_price - entry_price) * units
    elif direction == "SELL":
        profit_loss_quote = (entry_price - exit_price) * units
    else:
        raise ValueError("Trade direction must be BUY or SELL.")

    if pair.upper().endswith("/JPY"):
        return profit_loss_quote / exit_price

    return profit_loss_quote

def analyse_market(prices):
    if prices is None or len(prices) < 30:
        return "HOLD", "Not enough market data.", 0, "UNKNOWN"

    short_average = sum(prices[-10:]) / 10
    long_average = sum(prices[-30:]) / 30

    previous_average = sum(prices[-20:-10]) / 10

    momentum = short_average - previous_average

    if short_average > long_average and momentum > 0:
        signal = "BUY"
        trend = "UPTREND"
        reason = "Short-term average is above long-term average and momentum is rising."
        confidence = 75

    elif short_average < long_average and momentum < 0:
        signal = "SELL"
        trend = "DOWNTREND"
        reason = "Short-term average is below long-term average and momentum is falling."
        confidence = 75

    else:
        signal = "HOLD"
        trend = "SIDEWAYS"
        reason = "Market direction is not sufficiently clear."
        confidence = 50

    return signal, reason, confidence, trend
    
    
    
st.set_page_config(
    page_title="AI Forex Trader",
    page_icon="📈",
    layout="wide"
)

if not test_credential_encryption():
    st.error("Credential encryption test failed.")
    st.stop()
st.markdown("""
<style>
/* Dashboard text visibility */
[data-testid="stMetricLabel"] {
    color: #172B4D !important;
    font-size: 16px !important;
    font-weight: 800 !important;
}

[data-testid="stMetricValue"] {
    color: #1455B8 !important;
    font-size: 28px !important;
    font-weight: 800 !important;
}

[data-testid="stMarkdownContainer"] p {
    color: #172B4D !important;
    font-weight: 600 !important;
}

[data-testid="stDataFrame"] {
    border: 1px solid #DCE5F2;
    border-radius: 10px;
}
/* Login screen improvements */
[data-testid="stWidgetLabel"] p {
    color: #172B4D !important;
    font-size: 18px !important;
    font-weight: 800 !important;
}

.stTextInput input {
    background-color: #FFFFFF !important;
    color: #172B4D !important;
    font-size: 17px !important;
    font-weight: 600 !important;
    border: 2px solid #1455B8 !important;
    border-radius: 10px !important;
    min-height: 48px;
}

.stTextInput input::placeholder {
    color: #64748B !important;
    font-weight: 500 !important;
}

.stButton > button {
    font-size: 17px !important;
    font-weight: 800 !important;
    min-height: 50px;
    border-radius: 12px;
}

.stApp {
    font-size: 16px;
}
.stApp {
    background-color: #F4F7FC;
    color: #172B4D;
}

[data-testid="stSidebar"] {
    background-color: #EAF1FC;
}

h1, h2, h3 {
    color: #1455B8;
}

.stButton > button {
    background-color: #1455B8;
    color: white;
    border-radius: 10px;
    border: none;
    font-weight: bold;
    min-height: 42px;
}

.stButton > button:hover {
    background-color: #0D3F8F;
    color: white;
}

[data-testid="stMetric"] {
    background-color: white;
    padding: 16px;
    border-radius: 12px;
    border: 1px solid #DCE5F2;
}
/* Make Login and Create Account clear */
[data-testid="stRadio"] label {
    color: #1455B8 !important;
    font-size: 18px !important;
    font-weight: 800 !important;
}

[data-testid="stRadio"] label p {
    color: #1455B8 !important;
    font-size: 18px !important;
    font-weight: 800 !important;
}

[data-testid="stRadio"] {
    margin-bottom: 15px;
}
/* Make all app messages readable */
[data-testid="stAlert"] {
    background-color: #EAF1FC !important;
    border: 1px solid #1455B8 !important;
}

[data-testid="stAlert"],
[data-testid="stAlert"] p,
[data-testid="stAlert"] span,
[data-testid="stAlert"] div {
    color: #172B4D !important;
    background-color: #EAF1FC !important;
    opacity: 1 !important;
    font-weight: 700 !important;
}
</style>
""", unsafe_allow_html=True)

def exness_build_atr_order_plan(
    entry_price,
    atr,
    side,
    equity,
    instrument_conditions,
    atr_multiplier=Decimal("1.5"),
    reward_multiple=Decimal("2")
):
    """Build conservative ATR stops/targets and size lots within 1% USD risk."""
    entry = Decimal(str(entry_price))
    atr_value = Decimal(str(atr))
    account_equity = Decimal(str(equity))
    multiplier = Decimal(str(atr_multiplier))
    reward = Decimal(str(reward_multiple))
    side = str(side).lower()

    if side not in ("buy", "sell"):
        raise ValueError("Invalid trade direction.")
    values = (entry, atr_value, account_equity, multiplier, reward)
    if any(not value.is_finite() for value in values):
        raise ValueError("Non-finite value in ATR order calculation.")
    if entry <= 0 or atr_value <= 0 or account_equity <= 0:
        raise ValueError("Entry, ATR and equity must be positive.")
    if multiplier <= 0 or reward != Decimal("2"):
        raise ValueError("Invalid stop-loss or risk-reward settings.")

    if instrument_conditions.get("quote_currency") != "USD":
        raise ValueError("USD risk conversion is not supported for this pair.")

    contract_size = Decimal(str(instrument_conditions.get("contract_size") or 0))
    minimum = Decimal(str(instrument_conditions.get("volume_min") or 0))
    maximum = Decimal(str(instrument_conditions.get("volume_max") or 0))
    step = Decimal(str(instrument_conditions.get("volume_step") or 0))
    digits = int(instrument_conditions.get("point_digits", -1))

    if (
        not contract_size.is_finite() or contract_size <= 0
        or not minimum.is_finite() or not maximum.is_finite()
        or not step.is_finite() or minimum <= 0
        or maximum < minimum or step <= 0
        or digits < 0 or digits > 10
    ):
        raise ValueError("Incomplete or invalid Exness instrument conditions.")

    price_unit = Decimal("1").scaleb(-digits)
    raw_distance = atr_value * multiplier
    stop_distance = raw_distance.quantize(
        price_unit, rounding="ROUND_CEILING"
    )
    if stop_distance <= 0:
        raise ValueError("ATR stop distance is below instrument precision.")

    if side == "buy":
        stop = (entry - stop_distance).quantize(
            price_unit, rounding="ROUND_FLOOR"
        )
        target = (entry + stop_distance * reward).quantize(
            price_unit, rounding="ROUND_CEILING"
        )
    else:
        stop = (entry + stop_distance).quantize(
            price_unit, rounding="ROUND_CEILING"
        )
        target = (entry - stop_distance * reward).quantize(
            price_unit, rounding="ROUND_FLOOR"
        )

    if stop <= 0 or target <= 0:
        raise ValueError("Calculated stop-loss or take-profit is invalid.")

    actual_stop_distance = abs(entry - stop)
    max_risk = account_equity * Decimal("0.01")
    raw_volume = max_risk / (actual_stop_distance * contract_size)

    if raw_volume < minimum:
        raise ValueError("Minimum permitted lot size would exceed the 1% risk limit.")

    steps = ((raw_volume - minimum) / step).to_integral_value(
        rounding="ROUND_FLOOR"
    )
    volume = minimum + steps * step
    volume = min(volume, maximum)

    if volume < minimum:
        raise ValueError("Calculated volume is below the broker minimum.")

    estimated_loss = actual_stop_distance * volume * contract_size
    if estimated_loss > max_risk:
        raise ValueError("Calculated volume exceeds the 1% risk limit.")

    return {
        "entry_price": format(entry, "f"),
        "stop_loss_price": format(stop, "f"),
        "take_profit_price": format(target, "f"),
        "volume": format(volume, "f"),
        "estimated_max_loss_usd": format(estimated_loss, "f"),
        "risk_limit_usd": format(max_risk, "f"),
        "risk_reward": "1:2",
        "atr_multiplier": format(multiplier, "f")
    }



def exness_build_dry_run_execution_plan(
    instrument,
    signal,
    trend,
    confidence,
    tick,
    atr,
    account_data,
    snapshot_data,
    instrument_conditions
):
    """Build and validate a proposed Exness order without submitting it."""
    instrument = str(instrument or "").upper().strip()
    signal = str(signal or "").upper().strip()
    trend = str(trend or "").upper().strip()

    # Only the two currently supported USD-quoted pairs are eligible.
    if instrument not in ("EURUSD", "GBPUSD"):
        raise ValueError(
            "Dry-run blocked: only EURUSD and GBPUSD are currently supported."
        )

    if signal not in ("BUY", "SELL"):
        raise ValueError("Dry-run blocked: AI signal is not BUY or SELL.")

    expected_trend = "UPTREND" if signal == "BUY" else "DOWNTREND"
    if trend != expected_trend:
        raise ValueError("Dry-run blocked: AI signal and market trend disagree.")

    try:
        confidence_value = int(confidence)
    except (TypeError, ValueError):
        raise ValueError("Dry-run blocked: invalid AI confidence value.")

    trade_score = 0
    trade_score += 40
    if confidence_value >= 70:
        trade_score += 30
    elif confidence_value >= 50:
        trade_score += 20
    trade_score += 30

    if trade_score < 80:
        raise ValueError(
            f"Dry-run blocked: AI score {trade_score}/100 is below 80."
        )

    if not isinstance(tick, dict):
        raise ValueError("Dry-run blocked: Exness tick is unavailable.")

    if str(tick.get("instrument", "")).upper() != instrument:
        raise ValueError("Dry-run blocked: tick instrument does not match.")

    side = signal.lower()
    entry_field = "ask" if side == "buy" else "bid"
    entry_price = Decimal(str(tick.get(entry_field) or 0))
    if not entry_price.is_finite() or entry_price <= 0:
        raise ValueError("Dry-run blocked: invalid executable tick price.")

    order_plan = exness_build_atr_order_plan(
        entry_price=entry_price,
        atr=atr,
        side=side,
        equity=snapshot_data.get(
            "snapshot", snapshot_data
        ).get("account_state", {}).get("equity", 0),
        instrument_conditions=instrument_conditions,
        atr_multiplier=Decimal("1.5"),
        reward_multiple=Decimal("2")
    )

    exness_check_order_safety(
        account_data=account_data,
        snapshot_data=snapshot_data,
        instrument_conditions=instrument_conditions,
        volume=order_plan["volume"],
        stop_loss_price=order_plan["stop_loss_price"],
        entry_price=order_plan["entry_price"],
        side=side,
        safety_test_mode=True,
        instrument=instrument
    )

    order_payload = exness_prepare_order(
        instrument,
        side,
        order_plan["volume"],
        order_plan["stop_loss_price"],
        order_plan["take_profit_price"]
    )

    return {
        "mode": "DRY_RUN_ONLY",
        "trade_score": trade_score,
        "instrument": instrument,
        "signal": signal,
        "entry_price_source": entry_field,
        "tick_timestamp": tick.get("timestamp"),
        "order_plan": order_plan,
        "order_payload_preview": order_payload,
        "order_submitted": False
    }


def exness_prepare_order(
    instrument,
    side,
    volume,
    stop_loss_price,
    take_profit_price
):
    payload = {
        "instrument": str(instrument).upper(),
        "side": str(side).lower(),
        "volume": format(Decimal(str(volume)), "f"),
        "stop_loss_price": format(
            Decimal(str(stop_loss_price)), "f"
        ),
        "take_profit_price": format(
            Decimal(str(take_profit_price)), "f"
        ),
        "comment": "AI Forex Trader - Demo"
    }

    if payload["side"] not in ["buy", "sell"]:
        raise ValueError("Invalid order direction.")

    return payload
    
import uuid

def exness_create_idempotency_key():
    return str(uuid.uuid4())
def exness_open_transaction_stream(host, account_id, timeout=15):
    """Subscribe to transaction events and wait for the initial state snapshot.

    The returned WebSocket remains open so a later order request can be
    correlated with its final transaction event. This helper never submits
    an order.
    """
    account_id = str(account_id).strip().lstrip("#")
    if not account_id.isdigit():
        raise ValueError("Invalid Exness account ID.")

    credentials = get_exness_credentials(account_id)
    if not credentials:
        raise ValueError("No Exness credentials found.")

    path = f"/v1/server-events/accounts/{account_id}/ws/events"
    headers = exness_signed_headers(
        path,
        method="GET",
        body=b"",
        idempotency_key="",
        api_key=credentials["api_key"],
        private_text=credentials["private_key"]
    )
    headers["User-Agent"] = "AI-Forex-Trader/1.0"

    if host.startswith("https://"):
        ws_host = "wss://" + host[len("https://"):]
    elif host.startswith("http://"):
        ws_host = "ws://" + host[len("http://"):]
    elif host.startswith(("wss://", "ws://")):
        ws_host = host
    else:
        raise ValueError("Invalid Exness access point.")

    connection = None
    try:
        connection = websocket.create_connection(
            ws_host.rstrip("/") + path,
            header=[f"{key}: {value}" for key, value in headers.items()],
            timeout=timeout
        )
        connection.send(json.dumps({
            "id": exness_create_idempotency_key(),
            "subscribe": {"event": "transactions"}
        }))

        acknowledgement = json.loads(connection.recv())
        if (
            not isinstance(acknowledgement, dict)
            or str(acknowledgement.get("code")) != "200"
        ):
            raise ValueError(
                f"Exness transaction subscription failed: {acknowledgement}"
            )

        deadline = time.monotonic() + timeout
        snapshot = None
        while time.monotonic() < deadline:
            connection.settimeout(
                min(2, max(0.2, deadline - time.monotonic()))
            )
            try:
                message = connection.recv()
            except websocket.WebSocketTimeoutException:
                continue

            if not message:
                raise ValueError(
                    "Exness closed the event stream before its state snapshot."
                )
            event = json.loads(message)
            if (
                isinstance(event, dict)
                and event.get("event_type") == "trading_state_snapshot"
            ):
                snapshot = event
                break

        if snapshot is None:
            raise ValueError(
                "Timed out waiting for Exness trading-state snapshot."
            )

        # Exness sends the actual trading state inside the event payload.
        snapshot_payload = snapshot.get("payload")
        if not isinstance(snapshot_payload, dict):
            raise ValueError(
                "Exness trading-state snapshot has no valid payload."
            )
        if not isinstance(snapshot_payload.get("positions"), list):
            raise ValueError(
                "Exness snapshot payload does not contain a positions list."
            )
        if not isinstance(snapshot_payload.get("account_state"), dict):
            raise ValueError(
                "Exness snapshot payload does not contain account state."
            )

        # Normalize to the shape expected by the existing safety checks.
        normalized_snapshot = {
            "event_type": snapshot.get("event_type"),
            "snapshot": snapshot_payload
        }
        return connection, acknowledgement, normalized_snapshot

    except Exception:
        if connection:
            connection.close()
        raise


def exness_wait_for_transaction_result(
    connection,
    client_request_id=None,
    operation_id=None,
    timeout=20
):
    """Wait for a final event correlated by request ID OR operation ID."""
    request_id = str(client_request_id or "").strip()
    expected_operation = (
        str(operation_id).strip() if operation_id is not None else ""
    )
    if not request_id and not expected_operation:
        raise ValueError(
            "A client request ID or Exness operation ID is required."
        )

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        connection.settimeout(
            min(2, max(0.2, deadline - time.monotonic()))
        )
        try:
            message = connection.recv()
        except websocket.WebSocketTimeoutException:
            continue

        if not message:
            raise ConnectionError(
                "Exness event stream closed before the order result arrived."
            )

        event = json.loads(message)
        if not isinstance(event, dict):
            continue
        if event.get("event_type") != "transaction_event":
            continue

        received_request = str(event.get("client_request_id") or "").strip()
        received_operation = str(event.get("operation_id") or "").strip()
        request_matches = bool(
            request_id and received_request == request_id
        )
        operation_matches = bool(
            expected_operation and received_operation == expected_operation
        )
        if not (request_matches or operation_matches):
            continue

        status = event.get("status")
        if status not in ("success", "rejected", "failed"):
            continue
        return event

    raise TimeoutError(
        "No matching final Exness transaction event was received."
    )


def exness_get_checked_operation_status(
    host,
    account_id,
    operation_id,
    client_request_id=None
):
    """Read status and verify the operation belongs to this request."""
    expected_operation = str(operation_id).strip()
    result = exness_get_operation_status(
        host, account_id, expected_operation
    )
    if not isinstance(result, dict):
        raise ValueError("Exness returned an invalid operation status response.")

    returned_operation = str(result.get("operation_id") or "").strip()
    if returned_operation != expected_operation:
        raise ValueError("Exness operation status ID did not match the request.")

    returned_request = str(result.get("client_request_id") or "").strip()
    expected_request = str(client_request_id or "").strip()
    if expected_request and returned_request and returned_request != expected_request:
        raise ValueError("Exness operation status request ID did not match.")

    status = result.get("status")
    if status not in ("pending", "confirmed", "rejected", "failed"):
        raise ValueError("Exness returned an unknown operation status.")
    return result


def exness_resolve_order_result(
    connection,
    host,
    account_id,
    client_request_id,
    operation_id=None,
    event_timeout=20,
    poll_timeout=20,
    poll_interval=2
):
    """Resolve an ACK using its event, then operation-status fallback.

    This function never submits or retries an order.
    """
    request_id = str(client_request_id or "").strip()
    operation = str(operation_id or "").strip()
    if not request_id:
        raise ValueError("The original idempotency key is required.")
    if poll_interval <= 0 or poll_timeout < 0:
        raise ValueError("Invalid operation-status polling settings.")

    try:
        event = exness_wait_for_transaction_result(
            connection,
            client_request_id=request_id,
            operation_id=operation or None,
            timeout=event_timeout
        )
        return {"source": "transaction_event", "result": event}
    except Exception as event_error:
        if not operation:
            raise TimeoutError(
                "No matching transaction event and no operation ID "
                "is available for status recovery. Do not retry the order."
            ) from event_error

    deadline = time.monotonic() + poll_timeout
    last_status = None
    while True:
        last_status = exness_get_checked_operation_status(
            host,
            account_id,
            operation,
            client_request_id=request_id
        )
        status = last_status["status"]
        if status in ("confirmed", "rejected", "failed"):
            return {
                "source": "operation_status",
                "result": last_status
            }
        if time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))

    raise TimeoutError(
        "Exness still reports the operation as pending. "
        "Reconcile the account snapshot and do not submit the order again."
    )



def exness_post_request(host, path, payload, idempotency_key, account_id):
    body = json.dumps(
        payload,
        separators=(",", ":")
    )

    credentials = get_exness_credentials(account_id)

    if not credentials:
        raise ValueError("No Exness credentials found for this account.")

    headers = exness_signed_headers(
        path,
        method="POST",
        body=body,
        idempotency_key=idempotency_key,
        api_key=credentials["api_key"],
        private_text=credentials["private_key"]
    )

    headers["Content-Type"] = "application/json"
    headers["Accept"] = "application/json"
    headers["User-Agent"] = "AI-Forex-Trader/1.0"

    response = requests.post(
        host + path,
        data=body.encode("utf-8"),
        headers=headers,
        timeout=15,
        allow_redirects=False
    )

    if response.status_code != 202:
        raise ValueError(
            f"Exness POST returned HTTP "
            f"{response.status_code}: {response.text}"
        )

    try:
        response_data = response.json()
    except ValueError:
        raise ValueError("Exness returned an invalid JSON acknowledgement.")

    if not isinstance(response_data, dict):
        raise ValueError("Exness returned an unexpected acknowledgement.")

    if response_data.get("status") != "accepted":
        raise ValueError("Exness did not confirm that the request was accepted.")

    operation_id = response_data.get("operation_id")

    if operation_id is not None:
        operation_id = str(operation_id)

        if (
            not operation_id.isdigit()
            or len(operation_id) > 20
            or int(operation_id) > 18446744073709551615
        ):
            raise ValueError("Exness returned an invalid operation ID.")

        response_data["operation_id"] = operation_id

    return response_data


def exness_check_order_safety(
    account_data,
    snapshot_data,
    instrument_conditions,
    volume,
    stop_loss_price,
    entry_price,
    side,
    safety_test_mode=False,
    instrument=None
):
    # Demo account only
    if account_data.get("is_demo") is not True:
        raise ValueError(
            "Trading blocked: Demo account required."
        )

    # Automatic trading must be ON
    if (
        not st.session_state.get("exness_auto_trading", False)
        and safety_test_mode is not True
    ):
        raise ValueError(
            "Trading blocked: Automatic trading is OFF."
    )

    # Check account trading status
    settings = account_data.get("settings", {})

    if settings.get("trade_mode") != "enabled":
        raise ValueError("Trading blocked: Account trading is disabled.")
    if instrument_conditions.get("trade_mode") != "enabled":
        raise ValueError(
            "Trading blocked: Exness has disabled this instrument."
        )

# Check Exness weekly trading sessions (UTC)
    trade_sessions = instrument_conditions.get("trade_sessions")

    if not isinstance(trade_sessions, list) or not trade_sessions:
        raise ValueError(
            "Trading blocked: Trading schedule unavailable."
        )

    now_utc = datetime.now(timezone.utc)

    day_numbers = {
        "Mon": 0,
        "Tue": 1,
        "Wed": 2,
        "Thu": 3,
        "Fri": 4,
        "Sat": 5,
        "Sun": 6
    }

    current_minute = (
        now_utc.weekday() * 1440
        + now_utc.hour * 60
        + now_utc.minute
    )
    session_is_open = False
    valid_sessions = 0

    for session in trade_sessions:
        if not isinstance(session, dict):
            continue

        if session.get("trade_mode") != "enabled":
            continue

        start = session.get("week_start_time", "")
        end = session.get("week_end_time", "")

        try:
            start_day, start_time = start.split(",", 1)
            end_day, end_time = end.split(",", 1)

            start_day_number = day_numbers[start_day.strip()]
            end_day_number = day_numbers[end_day.strip()]

            start_clock = datetime.strptime(
                start_time.strip(), "%H:%M:%S"
            )

            end_clock = datetime.strptime(
                end_time.strip(), "%H:%M:%S"
            )

            start_minute = (
                start_day_number * 1440
                + start_clock.hour * 60
                + start_clock.minute
            )

            end_minute = (
                end_day_number * 1440
                + end_clock.hour * 60
                + end_clock.minute
            )

            valid_sessions += 1

            if start_minute <= end_minute:
                if start_minute <= current_minute <= end_minute:
                    session_is_open = True
                    break
            else:
                if (
                    current_minute >= start_minute
                    or current_minute <= end_minute
                ):
                    session_is_open = True
                    break

        except (ValueError, KeyError, AttributeError):
            continue

    if valid_sessions == 0:
        raise ValueError(
            "Trading blocked: No valid enabled sessions found."
        )

    if not session_is_open:
        raise ValueError(
            "Trading blocked: Outside Exness trading hours."
        )

    # Verify open positions
    snapshot = snapshot_data.get("snapshot", snapshot_data)
    positions = snapshot.get("positions")

    if not isinstance(positions, list):
        raise ValueError("Cannot verify open positions.")

    if len(positions) >= 3:
        raise ValueError("Maximum 3 open positions reached.")

    requested_instrument = str(instrument or "").upper().strip()
    if not requested_instrument:
        raise ValueError("Cannot verify requested instrument for duplicate-position check.")
    for position in positions:
        if not isinstance(position, dict):
            raise ValueError("Cannot verify an existing open position.")
        open_instrument = str(position.get("instrument", "")).upper().strip()
        if open_instrument == requested_instrument:
            raise ValueError(
                f"Trade blocked: An open {requested_instrument} position already exists."
            )
    # Verify equity and daily loss
    account_state = snapshot.get("account_state", {})
    current_equity = Decimal(str(account_state.get("equity", 0)))

    starting_equity = Decimal(str(
        st.session_state.get("exness_daily_starting_equity", 0)
    ))

    if starting_equity <= 0 or current_equity <= 0:
        raise ValueError("Cannot verify account equity.")

    daily_loss = starting_equity - current_equity

    if daily_loss >= starting_equity * Decimal("0.05"):
        raise ValueError("5% daily loss limit reached.")

    # Validate actual instrument volume limits
    minimum = Decimal(str(instrument_conditions.get("volume_min") or 0))
    maximum = Decimal(str(instrument_conditions.get("volume_max") or 0))
    step = Decimal(str(instrument_conditions.get("volume_step") or 0))
    requested_volume = Decimal(str(volume))

    if minimum <= 0 or maximum <= 0 or step <= 0:
        raise ValueError("Instrument volume conditions unavailable.")

    if requested_volume < minimum or requested_volume > maximum:
        raise ValueError("Volume outside permitted instrument limits.")

    if (requested_volume - minimum) % step != 0:
        raise ValueError("Invalid instrument volume increment.")

    # Validate stop-loss and entry price
    stop = Decimal(str(stop_loss_price))
    entry = Decimal(str(entry_price))

    if stop <= 0 or entry <= 0:
        raise ValueError("Invalid entry or stop-loss price.")

    if side == "buy" and stop >= entry:
        raise ValueError("BUY stop-loss must be below entry price.")

    if side == "sell" and stop <= entry:
        raise ValueError("SELL stop-loss must be above entry price.")

    if side not in ["buy", "sell"]:
        raise ValueError("Invalid trade direction.")
    # Maximum 1% risk per trade
    contract_size = Decimal(str(
        instrument_conditions.get("contract_size") or 0
    ))

    quote_currency = instrument_conditions.get(
        "quote_currency"
    )

    if quote_currency != "USD":
        raise ValueError(
            "Trading blocked: USD risk conversion is not yet supported for this pair."
        )

    if (
        not contract_size.is_finite()
        or contract_size <= 0
        or not entry.is_finite()
        or not stop.is_finite()
        or not requested_volume.is_finite()
    ):
        raise ValueError("Invalid risk calculation values.")

    potential_loss = (
        abs(entry - stop)
        * requested_volume
        * contract_size
    )

    maximum_risk = current_equity * Decimal("0.01")

    if potential_loss > maximum_risk:
        raise ValueError(
            f"Trade blocked: Potential loss ${potential_loss:.2f} "
            f"exceeds the 1% risk limit of ${maximum_risk:.2f}."
        )

    # Validate price precision
    digits = int(instrument_conditions.get("point_digits", 0))

    if max(0, -stop.as_tuple().exponent) > digits:
        raise ValueError("Stop-loss price precision is invalid.")

    if max(0, -entry.as_tuple().exponent) > digits:
        raise ValueError("Entry price precision is invalid.")

    return True



st.title("📈 AI Forex Trader")
st.caption("Your automated Forex trading platform")

# Create a separate Supabase client for each Streamlit session
if "supabase_client" not in st.session_state:
    try:
        st.session_state.supabase_client = create_client(
            st.secrets["SUPABASE_URL"],
            st.secrets["SUPABASE_KEY"]
        )
    except Exception:
        st.error("Check your Supabase settings in Streamlit Secrets.")
        st.stop()

supabase = st.session_state.supabase_client

if "user" not in st.session_state:
    st.session_state.user = None
if "exness_daily_pnl" not in st.session_state:
    st.session_state.exness_daily_pnl = 0.0

if "exness_daily_starting_equity" not in st.session_state:
    st.session_state.exness_daily_starting_equity = 0.0

if st.session_state.user is None:

    action = st.radio(
        "Choose an option",
        ["Login", "Create Account"]
    )

    email = st.text_input("Email address")
    password = st.text_input("Password", type="password")

    if action == "Create Account":

        if st.button("Register"):
            if not email or len(password) < 8:
                st.warning("Enter an email and a password of at least 8 characters.")
            else:
                try:
                    result = supabase.auth.sign_up({
                        "email": email,
                        "password": password
                    })

                    if result.session:
                        st.session_state.user = {
                            "email": result.user.email,
                            "id": result.user.id
                        }
                        st.rerun()
                    else:
                        st.success(
                            "Check your email to confirm your account, then log in."
                        )

                except Exception:
                    st.error("Registration failed. Check your details.")

    else:

        if st.button("Login"):
            if not email or not password:
                st.warning("Enter your email and password.")
            else:
                try:
                    result = supabase.auth.sign_in_with_password({
                        "email": email,
                        "password": password
                    })

                
                    supabase.auth.set_session(
                    result.session.access_token,
                    result.session.refresh_token
                    ) 

                    st.session_state.user = {
                   "email": result.user.email,
                   "id": result.user.id
                   }


                    st.rerun()

                except Exception as e:
                    st.error(f"Session check error: {e}")

else:

    if st.button("🔄 Refresh Dashboard"):
        st.rerun()

    try:
        user = supabase.auth.get_user().user

        if user.id != st.session_state.user["id"]:
            raise Exception("User session mismatch")

        supabase.table("profiles").upsert({
            "id": user.id
        }).execute()

        profile_result = supabase.table("profiles").select(
            "role"
        ).eq("id", user.id).single().execute()

        user_role = profile_result.data["role"]

        st.success("Welcome, " + user.email)
        # Main navigation
        st.sidebar.title("AI Forex Trader")

        selected_page = st.sidebar.radio(
            "Navigation",
            ["Dashboard", "AI Trading", "History", "Settings", "Support"]
        )
        if selected_page == "Dashboard":
            st.subheader("Your Trading Dashboard")

        if selected_page == "Settings":
            st.subheader("Connect Your Exness Account")

            # Retrieve saved Exness account ID
            try:
                saved_credentials_result = supabase.table(
                    "user_exness_credentials"
                ).select(
                    "account_id"
                ).eq(
                    "user_id", user.id
                ).execute()

                saved_account_id = ""

                for record in (saved_credentials_result.data or []):
                    candidate = str(
                        record.get("account_id") or ""
                    ).strip().lstrip("#")

                    if candidate.isdigit():
                        saved_account_id = candidate
                        break

                if saved_account_id:
                    st.session_state.user_exness_account_id = saved_account_id
                else:
                    st.warning("No valid saved Exness Account ID was found.")

            except Exception as e:
                st.error(f"Could not load saved Exness account: {e}")

            exness_account_id = st.text_input(
                "Exness Account ID",
                key="user_exness_account_id"
            )
            # Background worker monitoring control
            try:
                worker_result = supabase.table(
                    "user_exness_credentials"
                ).select(
                    "account_id, worker_enabled"
                ).eq(
                    "user_id", user.id
                ).execute()

                worker_record = None
                entered_id = exness_account_id.strip().lstrip("#")

                for record in (worker_result.data or []):
                    saved_id = str(
                        record.get("account_id") or ""
                    ).strip().lstrip("#")

                    if saved_id == entered_id:
                        worker_record = record
                        break

                if worker_record:
                    saved_enabled = bool(
                        worker_record.get("worker_enabled", False)
                    )

                    worker_choice = st.checkbox(
                        "Enable Exness Background Monitoring",
                        value=saved_enabled,
                        key=f"worker_monitor_{entered_id}",
                        help="Background monitoring only. This does not enable trading."
                    )

                    if worker_choice != saved_enabled:
                        supabase.table(
                            "user_exness_credentials"
                        ).update({
                            "worker_enabled": worker_choice
                        }).eq(
                            "user_id", user.id
                        ).eq(
                            "account_id",
                            worker_record["account_id"]
                        ).execute()

                        st.success(
                            "Background monitoring setting updated."
                        )

                else:
                    st.info(
                        "No matching saved Exness credentials found."
                    )

            except Exception as e:
                st.error(
                    f"Could not load worker monitoring setting: {e}"
                )

            st.success("Your saved Exness account details are available.")

            update_credentials = st.checkbox(
                "Update Exness API credentials"
            )

            if update_credentials:

                exness_api_key = st.text_input(
                    "New Exness API Key",
                    type="password",
                    key="user_exness_api_key"
                )

                exness_private_key = st.text_area(
                    "New Exness Private Key",
                    key="user_exness_private_key"
                )

                if st.button("Save Updated Exness Credentials"):
                    try:
                        if not exness_account_id.strip() or not exness_api_key.strip() or not exness_private_key.strip():
                            raise ValueError("All credential fields are required.")

                        save_exness_credentials(
                            exness_account_id.strip(),
                            exness_api_key.strip(),
                            exness_private_key.strip()
                        )

                        st.success("Exness credentials updated securely.")

                    except Exception as e:
                        st.error(f"Could not update credentials: {e}")
        if "exness_auto_trading" not in st.session_state:
            st.session_state.exness_auto_trading = False
            
        if selected_page == "AI Trading":
            st.session_state.exness_auto_trading = st.toggle(
                "Enable Exness Automatic Trading",
                value=st.session_state.exness_auto_trading,
                help="Automatic trading is disabled by default."
            )
        # Restore today's Exness starting equity from Supabase
        from datetime import datetime
        from zoneinfo import ZoneInfo

        exness_today = datetime.now(
            ZoneInfo("Africa/Lagos")
        ).date()

        saved_exness_snapshot = supabase.table(
            "exness_daily_snapshots"
        ).select("starting_equity, daily_pnl").eq(
            "user_id", user.id
        ).eq(
            "snapshot_date", exness_today.isoformat()
        ).limit(1).execute()

        if saved_exness_snapshot.data:
            saved_exness_data = saved_exness_snapshot.data[0]

            st.session_state.exness_daily_starting_equity = float(
                saved_exness_data.get("starting_equity") or 0
            )

            st.session_state.exness_daily_pnl = float(
                saved_exness_data.get("daily_pnl") or 0
            )
        if "exness_balance" not in st.session_state:
            st.session_state.exness_balance = None

        if "exness_equity" not in st.session_state:
            st.session_state.exness_equity = None

        if "exness_margin" not in st.session_state:
            st.session_state.exness_margin = None
        if "exness_floating_pnl" not in st.session_state:
            st.session_state.exness_floating_pnl = 0.0

        # Restore the latest saved Exness account information
        try:
            saved_exness = supabase.table(
                "exness_account_snapshots"
            ).select("*").eq(
                "user_id", user.id
            ).limit(1).execute()

            if saved_exness.data:
                saved = saved_exness.data[0]

                st.session_state.exness_balance = saved.get("balance")
                st.session_state.exness_equity = saved.get("equity")
                st.session_state.exness_margin = saved.get("used_margin")
                st.session_state.exness_floating_pnl = (
                    saved.get("floating_pnl") or 0.0
                )

        except Exception as e:
            st.warning(
                f"Could not restore Exness account information: {e}"
            )
        if selected_page == "Dashboard":
            st.subheader("Exness Demo Account")

            if st.session_state.exness_balance is not None:
                exness_col1, exness_col2, exness_col3, exness_col4 = st.columns(4)

                with exness_col1:
                    st.metric(
                        "Account Balance",
                        f"${float(st.session_state.exness_balance):,.2f}"
                    )

                with exness_col2:
                    st.metric(
                        "Account Equity",
                        f"${float(st.session_state.exness_equity):,.2f}"
                        if st.session_state.exness_equity is not None else "N/A"
                    )

                with exness_col3:
                    st.metric(
                        "Used Margin",
                        f"${float(st.session_state.exness_margin):,.2f}"
                        if st.session_state.exness_margin is not None else "N/A"
                    )

                with exness_col4:
                    st.metric(
                        "Floating Profit/Loss",
                        f"${float(st.session_state.exness_floating_pnl):,.2f}"
                    )
            else:
                st.info("Connect your Exness Demo account to display its balance.")

            st.info("You are currently in demo mode.")
            st.metric(
                "Today's Exness Profit/Loss",
                f"${st.session_state.exness_daily_pnl:,.2f}"
            )

            exness_starting_equity = float(
                st.session_state.get("exness_daily_starting_equity", 0) or 0
            )
            exness_daily_loss_limit = exness_starting_equity * 0.05

            if exness_starting_equity <= 0:
                st.warning(
                    "Exness daily loss limit unavailable. "
                    "Starting equity has not been verified."
                )
            elif st.session_state.exness_daily_pnl <= -exness_daily_loss_limit:
                st.error(
                    f"WARNING: Your 5% daily Exness loss limit "
                    f"(${exness_daily_loss_limit:,.2f}) has been reached."
                )
            else:
                st.success(
                    f"Your Exness daily loss is within the "
                    f"5% limit (${exness_daily_loss_limit:,.2f})."
                )

            if st.session_state.exness_daily_pnl >= 50:
                st.success(
                    "PROFIT TARGET REACHED! Your Exness Demo account "
                    "has reached today's $50 profit target."
                )

            st.subheader("Exness Daily Performance Summary")

            if st.session_state.exness_balance is not None:
                st.metric(
                    "Starting Equity",
                    f"${st.session_state.get('exness_daily_starting_equity', 0):,.2f}"
                )
                st.metric(
                    "Current Equity",
                    f"${float(st.session_state.exness_equity):,.2f}"
                )
                st.metric(
                    "Today's Profit/Loss",
                    f"${st.session_state.exness_daily_pnl:,.2f}"
                )

                if st.session_state.exness_daily_pnl >= 50:
                    st.success("Daily profit target reached: +$50!")
                elif st.session_state.exness_daily_pnl <= -exness_daily_loss_limit:
                    st.error(
                        f"Daily loss limit reached: "
                        f"-${exness_daily_loss_limit:,.2f} (5%)."
                    )
                else:
                    st.info("Daily performance is within your limits.")

            st.subheader("Exness Weekly Performance Report")

            from datetime import timedelta, datetime
            from zoneinfo import ZoneInfo

            today = datetime.now(ZoneInfo("Africa/Lagos")).date()
            week_start = today - timedelta(days=today.weekday())

            weekly_records = supabase.table(
                "exness_daily_snapshots"
            ).select("daily_pnl").eq(
                "user_id", user.id
            ).gte(
                "snapshot_date", week_start.isoformat()
            ).lte(
                "snapshot_date", today.isoformat()
            ).execute()

            daily_results = [
                float(record["daily_pnl"])
                for record in (weekly_records.data or [])
                if record.get("daily_pnl") is not None
            ]

            weekly_profit = sum(daily_results)
            profitable_days = sum(1 for result in daily_results if result > 0)
            losing_days = sum(1 for result in daily_results if result < 0)

            st.metric("Weekly Profit/Loss", f"${weekly_profit:,.2f}")
            st.metric("Profitable Days", profitable_days)
            st.metric("Losing Days", losing_days)

            st.subheader("Exness Monthly Performance Report")

            month_start = today.replace(day=1)

            monthly_records = supabase.table(
                "exness_daily_snapshots"
            ).select("daily_pnl").eq(
                "user_id", user.id
            ).gte(
                "snapshot_date", month_start.isoformat()
            ).lte(
                "snapshot_date", today.isoformat()
            ).execute()

            monthly_results = [
                float(record["daily_pnl"])
                for record in (monthly_records.data or [])
                if record.get("daily_pnl") is not None
            ]

            monthly_profit = sum(monthly_results)
            monthly_profitable_days = sum(
                1 for result in monthly_results if result > 0
            )
            monthly_losing_days = sum(
                1 for result in monthly_results if result < 0
            )

            st.metric("Monthly Profit/Loss", f"${monthly_profit:,.2f}")
            st.metric("Monthly Profitable Days", monthly_profitable_days)
            st.metric("Monthly Losing Days", monthly_losing_days)

            st.subheader("Exness Risk Management Dashboard")

            starting_equity = st.session_state.get(
                "exness_daily_starting_equity", 0
            )

            if starting_equity > 0:
                daily_drawdown = (
                    -st.session_state.exness_daily_pnl / starting_equity
                ) * 100

                st.metric("Daily Drawdown", f"{daily_drawdown:.2f}%")

                if daily_drawdown >= 5:
                    st.warning(
                        "RISK WARNING: Daily drawdown has reached 5% or more."
                    )
                else:
                    st.success("Daily drawdown is currently below 5%.")
            else:
                st.metric("Daily Drawdown", "Unavailable")
                st.warning(
                    "Cannot calculate daily drawdown because "
                    "starting equity is unavailable."
                )
            
            st.subheader("Exness Open Positions")

            exness_positions = st.session_state.get(
                "exness_positions", []
            )

            if exness_positions:
                st.write(f"Open positions: {len(exness_positions)}")
                st.json(exness_positions)
            else:
                st.info("There are currently no open Exness positions.")
        max_demo_positions = 3
        open_demo_positions = supabase.table(
            "demo_trades"
        ).select("id").eq(
            "user_id", user.id
        ).eq(
            "status", "OPEN"
        ).execute().data or []

        st.metric(
            "Maximum Demo Positions",
            f"{len(open_demo_positions)} / {max_demo_positions}"
        )

        if len(open_demo_positions) >= max_demo_positions:
            st.warning(
                "Maximum demo positions reached. "
                "Do not open another demo trade."
            )
        else:
            st.success(
                "Demo position limit has not been reached."
            )
        if selected_page == "AI Trading":
            st.title("📊 Demo Trading Simulator")
            st.caption("Monitor your demo account, manage risk, and review open trades.")
            st_autorefresh(interval=60 * 1000, key="demo_trade_refresh")

        # Calculate demo balance
        closed_trades = supabase.table("demo_trades") \
            .select("profit_loss, created_at, closed_at, status") \
            .eq("user_id", user.id) \
            .eq("status", "CLOSED") \
            .execute()

        total_profit = sum(
            float(item.get("profit_loss") or 0)
            for item in (closed_trades.data or [])
        )

        demo_balance = 1000.0 + total_profit
        
        # Save or restore today's demo starting equity
        demo_check_date = get_lagos_date()

        today_closed_profit = 0.0

        for item in (closed_trades.data or []):
            closed_at = item.get("closed_at")

            if not closed_at:
                continue

            closed_dt = datetime.fromisoformat(
                closed_at.replace("Z", "+00:00")
            )

            if closed_dt.tzinfo is None:
                closed_dt = closed_dt.replace(
                    tzinfo=ZoneInfo("Africa/Lagos")
                )

            closed_dt = closed_dt.astimezone(
                ZoneInfo("Africa/Lagos")
            )

            if closed_dt.date() == demo_check_date:
                today_closed_profit += float(
                    item.get("profit_loss") or 0
                )

        demo_starting_equity = (
            demo_balance - today_closed_profit
        )

        try:
            demo_snapshot = supabase.table(
                "demo_daily_snapshots"
            ).select("*").eq(
                "user_id", user.id
            ).eq(
                "snapshot_date", demo_check_date.isoformat()
            ).limit(1).execute()

            if not demo_snapshot.data:
                supabase.table(
                    "demo_daily_snapshots"
                ).insert({
                    "user_id": user.id,
                    "snapshot_date": demo_check_date.isoformat(),
                    "starting_equity": demo_starting_equity,
                    "ending_equity": demo_balance,
                    "daily_pnl": today_closed_profit
                }).execute()

        except Exception as e:
            st.error(
                f"Could not save demo daily starting equity: {e}"
            )

        open_trade_count = supabase.table("demo_trades").select(
            "id", count="exact"
        ).eq(
            "user_id", user.id
        ).eq(
            "status", "OPEN"
        ).execute().count or 0
        if selected_page == "AI Trading":
            st.subheader("Demo Account Overview")

            col1, col2 = st.columns(2)

            with col1:
                st.metric(
                    "💰 Demo Balance",
                    f"${demo_balance:,.2f}"
                )

            with col2:
                st.metric(
                    "📊 Open Trades",
                    open_trade_count
                )
            # Demo Risk Information
            demo_risk_limit = demo_balance * 0.01

            st.subheader("🛡️ Demo Risk Information")
            st.caption("Your demo account uses a maximum risk limit of 1% per trade.")

            risk_col1, risk_col2 = st.columns(2)

            with risk_col1:
                st.metric(
                    "Current Demo Balance",
                    f"${demo_balance:,.2f}"
                )

            with risk_col2:
                st.metric(
                    "Maximum Risk Per Trade",
                    f"${demo_risk_limit:,.2f}"
                )
            st.subheader("Demo Risk Calculator")

            risk_preview_pair = st.selectbox(
                "Choose Forex Pair",
                ["EUR/USD", "GBP/USD", "USD/JPY"],
                key="risk_preview_pair"
            )

            if st.button(
                "Calculate Position Size",
                key="calculate_risk_preview"
            ):
                preview_prices, preview_error = get_historical_prices(
                    risk_preview_pair
                )

                if not preview_prices:
                    st.warning(
                        f"Could not calculate position size: {preview_error}"
                    )
                else:
                    preview_entry = float(preview_prices[-1])

                    preview_stop = (
                        preview_entry * 0.995
                    )

                    preview_stop_distance = abs(
                        preview_entry - preview_stop
                    )

                    if risk_preview_pair.endswith("/JPY"):
                        preview_risk_per_unit = (
                            preview_stop_distance / preview_stop
                        )
                    else:
                        preview_risk_per_unit = preview_stop_distance

                    preview_units = int(
                        demo_risk_limit / preview_risk_per_unit
                    )

                    st.metric(
                        "Estimated Trade Units",
                        f"{preview_units:,}"
                    )
                

                    st.metric(
                        "Maximum Risk",
                        f"${demo_risk_limit:,.2f}"
                    )

                    st.metric(
                        "Estimated Entry Price",
                        f"{preview_entry:.5f}"
                    )
        
            st.subheader("Stop-Loss and Take-Profit Calculator")

            trade_direction = st.selectbox(
                "Trade Direction",
                ["BUY", "SELL"],
                key="risk_trade_direction"
            )

            stop_loss_percent = st.number_input(
                "Stop-Loss Percentage",
                min_value=0.1,
                max_value=5.0,
                value=0.5,
                step=0.1,
                key="risk_sl_percent"
            )

            take_profit_percent = st.number_input(
                "Take-Profit Percentage",
                min_value=0.1,
                max_value=10.0,
                value=1.0,
                step=0.1,
                key="risk_tp_percent"
            )

            if st.button(
                "Calculate Stop-Loss and Take-Profit",
                key="calculate_sl_tp"
            ):
                sltp_prices, sltp_error = get_historical_prices(
                    risk_preview_pair
                )

                if not sltp_prices:
                    st.warning(
                        f"Market data unavailable: {sltp_error}"
                    )
                else:
                    entry_price = float(sltp_prices[-1])

                    if trade_direction == "BUY":
                        stop_price = entry_price * (
                            1 - stop_loss_percent / 100
                        )
                        target_price = entry_price * (
                            1 + take_profit_percent / 100
                        )
                    else:
                        stop_price = entry_price * (
                        1 + stop_loss_percent / 100
                        )
                        target_price = entry_price * (
                            1 - take_profit_percent / 100
                        )

                    stop_distance = abs(
                        entry_price - stop_price
                    )

                    if risk_preview_pair.endswith("/JPY"):
                        risk_per_unit = (
                            stop_distance / stop_price
                        )
                    else:
                        risk_per_unit = stop_distance

                    if risk_per_unit <= 0:
                        st.error("Invalid stop-loss calculation.")
                    else:
                        estimated_units = int(
                            demo_risk_limit / risk_per_unit
                        )

                        estimated_loss = (
                            estimated_units * risk_per_unit
                        )

                            
                    if risk_preview_pair.endswith("/JPY"):
                        estimated_profit = (
                            estimated_units
                            * abs(target_price - entry_price)
                            / target_price
                        )
                    else:
                        estimated_profit = (
                            estimated_units
                            * abs(target_price - entry_price)
                        )

                        st.metric(
                            "Estimated Entry Price",
                            f"{entry_price:.5f}"
                        )

                        st.metric(
                            "Estimated Trade Units",
                            f"{estimated_units:,}"
                        )

                        st.metric(
                            "Stop-Loss Price",
                            f"{stop_price:.5f}"
                        )

                        st.metric(
                            "Take-Profit Price",
                            f"{target_price:.5f}"
                        )

                        st.metric(
                            "Estimated Loss",
                            f"${estimated_loss:,.2f}"
                        )

                        st.metric(
                            "Estimated Profit",
                            f"${estimated_profit:,.2f}"
                        )

                        st.metric(
                            "Risk-to-Reward Ratio",
                            f"1:{take_profit_percent / stop_loss_percent:.2f}"
                        )
                    
            today = datetime.now().date()

            today_closed_trades = [
                trade for trade in (closed_trades.data or [])
                if trade.get("closed_at")
                and datetime.fromisoformat(
                    trade["closed_at"].replace("Z", "+00:00")
                ).date() == today
            ]

            today_profit = sum(
                float(trade.get("profit_loss") or 0)
                for trade in today_closed_trades
            )

            today_wins = sum(
                1 for trade in today_closed_trades
                if float(trade.get("profit_loss") or 0) > 0
            )

            today_losses = sum(
                1 for trade in today_closed_trades
                if float(trade.get("profit_loss") or 0) < 0
            )
            st.subheader("Daily Trading Performance")

            st.metric("Trades Closed Today", len(today_closed_trades))

            st.metric("Today's Profit / Loss", f"${today_profit:.2f}")

            st.metric("Winning Trades Today", today_wins)

            st.metric("Losing Trades Today", today_losses)
            week_start = today - timedelta(days=today.weekday())

            weekly_closed_trades = [
                trade for trade in (closed_trades.data or [])
                if trade.get("closed_at")
                and week_start <= datetime.fromisoformat(
                    trade["closed_at"].replace("Z", "+00:00")
                ).date() <= today
            ]

            weekly_profit = sum(
                float(trade.get("profit_loss") or 0)
                for trade in weekly_closed_trades
            )

            weekly_wins = sum(
                1 for trade in weekly_closed_trades
                if float(trade.get("profit_loss") or 0) > 0
            )

            weekly_losses = sum(
                1 for trade in weekly_closed_trades
                if float(trade.get("profit_loss") or 0) < 0
            )
            st.subheader("Weekly Trading Performance")

            st.metric("Trades Closed This Week", len(weekly_closed_trades))

            st.metric("Weekly Profit / Loss", f"${weekly_profit:.2f}")

            st.metric("Winning Trades This Week", weekly_wins)

            st.metric("Losing Trades This Week", weekly_losses)
            month_start = today.replace(day=1)

            monthly_closed_trades = [
                trade for trade in (closed_trades.data or [])
                if trade.get("closed_at")
                and month_start <= datetime.fromisoformat(
                    trade["closed_at"].replace("Z", "+00:00")
                ).date() <= today
            ]

            monthly_profit = sum(
                float(trade.get("profit_loss") or 0)
                for trade in monthly_closed_trades
            )

            monthly_wins = sum(
                1 for trade in monthly_closed_trades
                if float(trade.get("profit_loss") or 0) > 0
            )

            monthly_losses = sum(
                1 for trade in monthly_closed_trades
                if float(trade.get("profit_loss") or 0) < 0
            )
            st.subheader("Monthly Trading Performance")

            st.metric("Trades Closed This Month", len(monthly_closed_trades))

            st.metric("Monthly Profit / Loss", f"${monthly_profit:.2f}")

            st.metric("Winning Trades This Month", monthly_wins)

            st.metric("Losing Trades This Month", monthly_losses)
            st.subheader("Trading Equity Curve")

            equity_data = pd.DataFrame(closed_trades.data or [])

            if not equity_data.empty:
                equity_data = equity_data.dropna(subset=["closed_at"])
                equity_data["closed_at"] = pd.to_datetime(
                    equity_data["closed_at"], utc=True
                )
                equity_data = equity_data.sort_values("closed_at")

                equity_data["profit_loss"] = pd.to_numeric(
                    equity_data["profit_loss"], errors="coerce"
                ).fillna(0)

                equity_data["balance"] = (
                    1000 + equity_data["profit_loss"].cumsum()
                )
                equity_data["peak_balance"] = equity_data["balance"].cummax()

                equity_data["drawdown"] = (
                    equity_data["peak_balance"] - equity_data["balance"]
                )

                equity_data["drawdown_percent"] = (
                    equity_data["drawdown"] /
                    equity_data["peak_balance"] * 100
                )

                max_drawdown = equity_data["drawdown_percent"].max()

                st.metric(
                    "Maximum Drawdown",
                    f"{max_drawdown:.2f}%"
                )

                st.line_chart(
                    equity_data.set_index("closed_at")["balance"]
                )
            else:
                st.info("Close some demo trades to see your equity curve.")
            st.metric("Simulator Balance", f"${demo_balance:.2f}")
            st.metric("Starting Balance", "$1,000.00")

            st.metric(
                "Total Profit / Loss",
                f"${total_profit:.2f}"
            )
            # Load all open trades
            open_trades = supabase.table("demo_trades") \
                .select("*") \
                .eq("user_id", user.id) \
                .eq("status", "OPEN") \
                .order("created_at", desc=True) \
                .execute()
            st.metric("Open Trades", len(open_trades.data or []))

            # Open a new trade
            st.subheader("Open a Demo Trade")

            demo_pair = st.selectbox(
                "Choose Demo Pair",
                ["EUR/USD", "GBP/USD", "USD/JPY"],
                key="multi_demo_pair"
            )

            demo_direction = st.selectbox(
                "Trade Direction",
                ["BUY", "SELL"],
                key="multi_demo_direction"
            )

            demo_entry = st.number_input(
                "Entry Price",
                min_value=0.00001,
                value=1.10000,
                format="%.5f",
                key="multi_demo_entry"
            )

            demo_units = st.number_input(
                "Trade Size (Units)",
                min_value=1,
                value=1000,
                key="multi_demo_units"
            )

        
        
            if st.button("Open Demo Trade", key="open_multi_demo"):

                try:
                    manual_check_date = get_lagos_date()

                    # Check today's starting demo equity
                    manual_snapshot = supabase.table(
                        "demo_daily_snapshots"
                    ).select("starting_equity").eq(
                        "user_id", user.id
                    ).eq(
                        "snapshot_date", manual_check_date.isoformat()
                    ).limit(1).execute()

                    manual_starting_equity = 0.0

                    if manual_snapshot.data:
                        manual_starting_equity = float(
                            manual_snapshot.data[0]["starting_equity"] or 0
                        )

                    manual_daily_loss_limit = (
                        manual_starting_equity * 0.05
                    )

                    # Check today's closed demo trades
                    manual_closed_result = supabase.table(
                        "demo_trades"
                    ).select("profit_loss, closed_at").eq(
                        "user_id", user.id
                    ).eq(
                        "status", "CLOSED"
                    ).execute()

                    manual_closed_loss = 0.0

                    for trade in (manual_closed_result.data or []):
                        closed_at = trade.get("closed_at")

                        if not closed_at:
                            continue

                        closed_dt = datetime.fromisoformat(
                            closed_at.replace("Z", "+00:00")
                        )

                        if closed_dt.tzinfo is None:
                            closed_dt = closed_dt.replace(
                                tzinfo=ZoneInfo("Africa/Lagos")
                            )

                        closed_dt = closed_dt.astimezone(
                            ZoneInfo("Africa/Lagos")
                        )

                        if closed_dt.date() == manual_check_date:
                            manual_closed_loss += float(
                                trade.get("profit_loss") or 0
                            )

                    # Calculate floating P/L on open trades
                    manual_open_pl = 0.0
                    manual_prices_available = True

                    manual_open_result = supabase.table(
                        "demo_trades"
                    ).select(
                        "currency_pair, direction, entry_price, trade_units"
                    ).eq(
                        "user_id", user.id
                    ).eq(
                        "status", "OPEN"
                    ).execute()

                    for trade in (manual_open_result.data or []):
                        live_prices, live_error = get_historical_prices(
                            trade["currency_pair"]
                        )

                        if live_error or not live_prices:
                            manual_prices_available = False
                            break

                        manual_open_pl += calculate_profit_loss_usd(
                            trade["currency_pair"],
                            trade["direction"],
                            float(trade["entry_price"]),
                            float(live_prices[-1]),
                            float(trade["trade_units"])
                            )

                    manual_daily_loss = (
                        manual_closed_loss + manual_open_pl
                    )

                    # Check existing shutdown
                    manual_lock_check = supabase.table(
                        "daily_trading_locks"
                    ).select("user_id").eq(
                        "user_id", user.id
                    ).eq(
                        "lock_date", manual_check_date.isoformat()
                    ).execute()

                    manual_locked = bool(manual_lock_check.data)

                    if not manual_prices_available:
                        st.error(
                            "Cannot verify open-trade losses because market "
                            "data is unavailable. Manual demo entries are paused."
                        )

                    elif manual_starting_equity <= 0:
                        st.error(
                            "Daily starting demo equity is unavailable. "
                            "Manual demo entries are paused."
                        )

                    else:
                        if (
                            manual_daily_loss <= -manual_daily_loss_limit
                            and not manual_locked
                        ):
                            supabase.table(
                                "daily_trading_locks"
                            ).insert({
                                "user_id": user.id,
                                "lock_date": manual_check_date.isoformat()
                            }).execute()

                            manual_locked = True

                        if manual_locked:
                            st.error(
                                "DAILY TRADING SHUTDOWN ACTIVE. "
                                "Manual demo trades are disabled until tomorrow."
                            )

                        elif manual_daily_loss <= -manual_daily_loss_limit:
                            st.error(
                                "The 5% daily loss limit has been reached. "
                                "Manual demo entries are disabled."
                            )

                        else:
                            existing = supabase.table(
                                "demo_trades"
                            ).select("id").eq(
                                "user_id", user.id
                            ).eq(
                                "currency_pair", demo_pair
                            ).eq(
                                "status", "OPEN"
                            ).execute()
                            manual_open_count = supabase.table(
                                "demo_trades"
                            ).select("id").eq(
                                "user_id", user.id
                            ).eq(
                                "status", "OPEN"
                            ).execute()
                        
                            if len(manual_open_count.data or []) >= 3:
                                st.error(
                                    "Maximum of 3 open demo trades reached. "
                                    "Close an existing trade before opening another."
                                )

                            elif existing.data:
                                st.warning(
                                    "You already have an open trade for this pair."
                                )

                            else:
                                # Calculate current demo balance
                                manual_total_profit = sum(
                                    float(item.get("profit_loss") or 0)
                                    for item in (manual_closed_result.data or [])
                                )

                                manual_demo_balance = (
                                    1000.0 + manual_total_profit
                                )

                                # Maximum risk: 1% of demo balance
                                manual_max_risk = (
                                    manual_demo_balance * 0.01
                                )

                                # Calculate stop-loss price
                                manual_stop_loss = (
                                    demo_entry * 0.995
                                    if demo_direction == "BUY"
                                    else demo_entry * 1.005
                                )

                                # Calculate possible loss at stop-loss
                                manual_possible_loss = abs(
                                    calculate_profit_loss_usd(
                                        demo_pair,
                                        demo_direction,
                                        demo_entry,
                                        manual_stop_loss,
                                        demo_units
                                    )
                                )

                                if manual_demo_balance <= 0:
                                    st.error(
                                        "Demo balance is zero or negative. "
                                        "Manual demo trades are disabled."
                                    )

                                elif manual_possible_loss > manual_max_risk:
                                    st.error(
                                        f"Trade rejected. Potential loss "
                                        f"(${manual_possible_loss:.2f}) exceeds "
                                        f"your 1% risk limit "
                                        f"(${manual_max_risk:.2f})."
                                    )

                                else:
                                    supabase.table("demo_trades").insert({
                                        "user_id": user.id,
                                        "currency_pair": demo_pair,
                                        "direction": demo_direction,
                                        "entry_price": demo_entry,
                                        "trade_units": demo_units,
                                        "stop_loss": manual_stop_loss,
                                        "take_profit": (
                                            demo_entry * 1.010
                                            if demo_direction == "BUY"
                                            else demo_entry * 0.990
                                        ),
                                        "status": "OPEN"
                                    }).execute()

                                    st.success(
                                        "Demo trade opened successfully!"
                                    )
                                    st.rerun()


                except Exception as e:
                    st.error(f"Could not open demo trade: {e}")

                

        
            # Show all open trades
            # Automatic Stop-Loss and Take-Profit Monitoring
            for trade in (open_trades.data or []):

                try:
                    prices, error = get_historical_prices(
                        trade["currency_pair"]
                    )

                    if not prices:
                        continue

                    current_price = float(prices[-1])
                    entry = float(trade["entry_price"])
                    units = float(trade["trade_units"])
                    stop_loss = float(trade["stop_loss"])
                    take_profit = float(trade["take_profit"])

                    if trade["direction"] == "BUY":
                        hit_stop = current_price <= stop_loss
                        hit_target = current_price >= take_profit
                    else:
                        hit_stop = current_price >= stop_loss
                        hit_target = current_price <= take_profit

                    profit_loss = calculate_profit_loss_usd(
                        trade["currency_pair"],
                        trade["direction"],
                        entry,
                        current_price,
                        units
                    )

                    if hit_stop or hit_target:

                        supabase.table("demo_trades").update({
                            "exit_price": current_price,
                            "profit_loss": profit_loss,
                            "status": "CLOSED",
                            "closed_at": get_lagos_now().isoformat()
                        }).eq(
                            "id", trade["id"]
                        ).eq(
                            "user_id", user.id
                        ).eq(
                            "status", "OPEN"
                        ).execute()

                        if hit_stop:
                            st.warning(
                                f"Stop-Loss triggered for {trade['currency_pair']}."
                            )
                        elif hit_target:
                            st.success(
                                f"Take-Profit reached for {trade['currency_pair']}."
                            )

                except Exception as e:
                    st.error(
                        f"Automatic trade monitoring error: {e}"
                    )

            st.subheader("Your Open Demo Trades")

            if open_trades.data:

                for trade in open_trades.data:

                    st.divider()

                    st.write("Pair:", trade["currency_pair"])
                    st.write("Direction:", trade["direction"])
                    st.write("Entry Price:", trade["entry_price"])
                    st.write("Trade Units:", trade["trade_units"])
                    st.write("Stop-Loss:", trade.get("stop_loss"))
                    st.write("Take-Profit:", trade.get("take_profit"))
                    exit_price = st.number_input(
                        f"Exit Price - {trade['currency_pair']}",
                        min_value=0.00001,
                        value=float(trade["entry_price"]),
                        format="%.5f",
                        key=f"exit_price_{trade['id']}"
                    )

                    if st.button(
                        f"Close {trade['currency_pair']} Trade",
                        key=f"close_trade_{trade['id']}"
                    ):

                        entry = float(trade["entry_price"])
                        units = float(trade["trade_units"])

                        profit_loss = calculate_profit_loss_usd(
                            trade["currency_pair"],
                            trade["direction"],
                            entry,
                            exit_price,
                            units
                        )

                        try:
                            supabase.table("demo_trades").update({
                                "exit_price": exit_price,
                                "profit_loss": profit_loss,
                                "status": "CLOSED",
                                "closed_at": get_lagos_now().isoformat()
                            }).eq(
                                "id", trade["id"]
                            ).eq(
                                "user_id", user.id
                            ).eq(
                                "status", "OPEN"
                            ).execute()

                            st.success(
                                f"Trade closed. Profit/Loss: ${profit_loss:.2f}"
                            )

                            st.rerun()

                        except Exception as e:
                            st.error(f"Could not close trade: {e}")

            else:
                st.info("You do not have any open demo trades.")
            

            pairs = [
                ("EUR", "USD"),
                ("GBP", "USD"),
                ("USD", "JPY")
             ]

            for base, quote in pairs:
                rate = get_forex_rate(base, quote)

                if rate is not None:
                    st.metric(f"{base}/{quote}", f"{rate:.5f}")
                else:
                    st.warning(f"Could not load {base}/{quote}")

            st.divider()
            st.subheader("Exness Manual Demo Order")

            st.caption(
                "Prepare a demo order for review. No trade is submitted here."
            )

            exness_pair = st.selectbox(
                "Exness Currency Pair",
                [
                    "EURUSD",
                    "GBPUSD",
                    "USDJPY",
                    "NZDUSD",
                    "AUDUSD",
                    "USDCHF",
                    "USDCAD"
                ],
                key="manual_exness_pair"
            )

            exness_side = st.selectbox(
                "Order Direction",
                ["buy", "sell"],
                key="manual_exness_side"
            )
            exness_entry_price = st.text_input(
                "Entry Price",
                value="",
                key="manual_exness_entry"
            )
            exness_volume = st.text_input(
                "Trade Volume",
                value="0.01",
                key="manual_exness_volume"
            )

            exness_stop_loss = st.text_input(
                "Stop-Loss Price",
                value="",
                key="manual_exness_stop"
            )

            exness_take_profit = st.text_input(
                "Take-Profit Price",
                value="",
                key="manual_exness_target"
            )
            if st.button(
                    "Review Exness Demo Order",
                    key="review_exness_manual_order"
                ):
                    try:
                        from decimal import Decimal

                        if not all([
                            exness_entry_price.strip(),
                            exness_stop_loss.strip(),
                            exness_take_profit.strip(),
                            exness_volume.strip()
                        ]):
                            raise ValueError(
                                "Enter the entry price, stop-loss, "
                                "take-profit and volume."
                            )

                        entry = Decimal(exness_entry_price)
                        stop = Decimal(exness_stop_loss)
                        target = Decimal(exness_take_profit)
                        volume = Decimal(exness_volume)

                        if not all(
                            value.is_finite()
                            for value in [entry, stop, target, volume]
                        ):
                            raise ValueError("Enter valid numbers.")

                        if min(entry, stop, target, volume) <= 0:
                            raise ValueError(
                                "All prices and volume must be above zero."
                            )

                        if exness_side == "buy":
                            if not stop < entry < target:
                                raise ValueError(
                                    "For a BUY order: Stop-Loss must be "
                                    "below Entry, and Take-Profit above Entry."
                                )
                        else:
                            if not target < entry < stop:
                                raise ValueError(
                                    "For a SELL order: Take-Profit must be "
                                    "below Entry, and Stop-Loss above Entry."
                                )

                        account_data = st.session_state.get(
                            "exness_account_data"
                        )
                        snapshot_data = st.session_state.get(
                            "exness_snapshot_data"
                        )
                        conditions = st.session_state.get(
                            "exness_instrument_conditions", {}
                        ).get(exness_pair)

                        if not account_data or not snapshot_data or not conditions:
                            raise ValueError(
                                "Connect your Exness demo account first."
                            )

                        exness_check_order_safety(
                            account_data,
                            snapshot_data,
                            conditions,
                            exness_volume,
                            exness_stop_loss,
                            exness_entry_price,
                            exness_side,
                            safety_test_mode=True
                        )

                        prepared_order = exness_prepare_order(
                            exness_pair,
                            exness_side,
                            exness_volume,
                            exness_stop_loss,
                            exness_take_profit
                        )

                        st.success("Exness demo order passed safety review.")
                        st.write("Prepared order details:")
                        st.json(prepared_order)
                        st.info(
                            "Review only. No order has been submitted."
                        )

                    except Exception as order_error:
                        st.error(
                            f"Order review failed: {order_error}"
                        )
            st.info(
                "Order submission is not connected yet. "
                "These details are for preparation only."
            )
            st.subheader("🤖 AI Trading Signals")

            st.info("Demo analysis only — no real trades are placed.")

            if st.button(
                "Run Exness AI Dry-Run Check (No Trade)",
                key="run_exness_ai_dry_run"
            ):
                st.session_state.exness_dry_run_results = []
                try:
                    dry_account = st.session_state.get("exness_account_data")
                    dry_snapshot = st.session_state.get("exness_snapshot_data")
                    dry_host = st.session_state.get("exness_access_point")
                    dry_account_id = st.session_state.get("exness_account_id")
                    dry_conditions = st.session_state.get(
                        "exness_instrument_conditions", {}
                    )

                    if not all([
                        dry_account,
                        dry_snapshot,
                        dry_host,
                        dry_account_id
                    ]):
                        raise ValueError(
                            "Connect your Exness demo account using "
                            "Test Exness Read-Only Connection first."
                        )

                    if dry_account.get("is_demo") is not True:
                        raise ValueError(
                            "Safety stop: only a confirmed Exness demo account is allowed."
                        )

                    for dry_pair, dry_symbol in [
                        ("EURUSD", "EUR/USD"),
                        ("GBPUSD", "GBP/USD")
                    ]:
                        try:
                            dry_prices, dry_price_error = get_historical_prices(
                                dry_symbol
                            )
                            if dry_price_error or not dry_prices:
                                raise ValueError(
                                    dry_price_error or "Market prices unavailable."
                                )

                            dry_signal, dry_reason, dry_confidence, dry_trend = (
                                analyse_market(dry_prices)
                            )

                            dry_score = 0
                            if (
                                dry_signal == "BUY"
                                and dry_trend == "UPTREND"
                            ) or (
                                dry_signal == "SELL"
                                and dry_trend == "DOWNTREND"
                            ):
                                dry_score += 40
                            if dry_confidence >= 70:
                                dry_score += 30
                            elif dry_confidence >= 50:
                                dry_score += 20
                            if dry_trend in ["UPTREND", "DOWNTREND"]:
                                dry_score += 30

                            if dry_score < 80:
                                st.session_state.exness_dry_run_results.append({
                                    "instrument": dry_pair,
                                    "status": "BLOCKED",
                                    "reason": (
                                        f"AI score {dry_score}/100 is below 80."
                                    )
                                })
                                continue

                            dry_pair_conditions = dry_conditions.get(dry_pair)
                            if not dry_pair_conditions:
                                raise ValueError(
                                    "Exness instrument conditions are unavailable."
                                )

                            dry_tick = exness_get_latest_tick(
                                dry_host,
                                dry_account_id,
                                dry_pair
                            )
                            dry_atr, dry_atr_error = get_historical_atr(
                                dry_symbol
                            )
                            if dry_atr_error or dry_atr is None:
                                raise ValueError(
                                    dry_atr_error or "ATR data unavailable."
                                )

                            dry_plan = exness_build_dry_run_execution_plan(
                                instrument=dry_pair,
                                signal=dry_signal,
                                trend=dry_trend,
                                confidence=dry_confidence,
                                tick=dry_tick,
                                atr=dry_atr,
                                account_data=dry_account,
                                snapshot_data=dry_snapshot,
                                instrument_conditions=dry_pair_conditions
                            )
                            st.session_state.exness_dry_run_results.append({
                                "instrument": dry_pair,
                                "status": "READY FOR REVIEW",
                                "plan": dry_plan
                            })

                        except Exception as pair_error:
                            st.session_state.exness_dry_run_results.append({
                                "instrument": dry_pair,
                                "status": "BLOCKED",
                                "reason": str(pair_error)
                            })

                except Exception as dry_error:
                    st.error(f"Exness dry-run could not start: {dry_error}")

            for dry_result in st.session_state.get(
                "exness_dry_run_results", []
            ):
                st.write(f"**{dry_result['instrument']} — {dry_result['status']}**")
                if dry_result["status"] == "READY FOR REVIEW":
                    st.json(dry_result["plan"])
                    st.success(
                        "Safety checks passed. This is a preview only; "
                        "no Exness order was submitted."
                    )
                else:
                    st.warning(dry_result.get("reason", "Trade blocked."))

            st.caption(
                "This check only analyses and prepares a proposed order. "
                "It never submits an order."
            )
        
       
            st.subheader("Risk Management Calculator")

            account_balance = float(demo_balance)

            st.metric(
                "Demo Account Balance",
                f"${account_balance:,.2f}"
            )

            risk_percent = st.slider(
                "Risk per Trade (%)",
                min_value=0.5,
                max_value=5.0,
                value=1.0,
                step=0.5
            )

            reward_ratio = st.selectbox(
                "Risk to Reward Ratio",
                ["1:1", "1:2", "1:3"]
            )

            risk_amount = account_balance * risk_percent / 100
            if risk_percent > 2:
                st.warning("High risk! You are risking more than 2% of your account.")
            else:
                st.success("Your selected risk is within the 2% limit.")
            reward_multiple = int(reward_ratio.split(":")[1])

            profit_target = risk_amount * reward_multiple

            st.metric("Maximum Demo Risk", f"${risk_amount:.2f}")

            st.metric("Potential Profit Target", f"${profit_target:.2f}")
        
        
            st.subheader("Stop-Loss and Take-Profit Calculator")

            trade_direction = st.selectbox(
                "Trade Direction",
                ["BUY", "SELL"]
            )

            entry_price = st.number_input(
                "Entry Price",
                min_value=0.00001,
                value=1.10000,
                format="%.5f"
            )

            stop_loss = st.number_input(
                "Stop-Loss Price",
                min_value=0.00001,
                value=1.09500,
                format="%.5f"
            )

            target_ratio = st.selectbox(
                "Target Risk-to-Reward",
                ["1:1", "1:2", "1:3"]
            )

            reward_multiple = int(target_ratio.split(":")[1])

            if trade_direction == "BUY" and stop_loss < entry_price:
                risk_distance = entry_price - stop_loss
                take_profit = entry_price + (risk_distance * reward_multiple)

                st.metric("Stop-Loss", f"{stop_loss:.5f}")
                st.metric("Take-Profit", f"{take_profit:.5f}")

            elif trade_direction == "SELL" and stop_loss > entry_price:
                risk_distance = stop_loss - entry_price
                take_profit = entry_price - (risk_distance * reward_multiple)

                st.metric("Stop-Loss", f"{stop_loss:.5f}")
                st.metric("Take-Profit", f"{take_profit:.5f}")

            else:
                st.warning("Your stop-loss price is on the wrong side of your entry price.")
            
            st.subheader("Position Size Calculator")

            st.info("This calculator assumes your account balance is in USD and uses EUR/USD or GBP/USD.")

            position_pair = st.selectbox(
                "Currency Pair for Position Size",
                ["EUR/USD", "GBP/USD"]
            )

            position_entry = st.number_input(
                "Position Entry Price",
                min_value=0.00001,
                value=1.10000,
                format="%.5f"
            )

            position_stop = st.number_input(
                "Position Stop-Loss Price",
                min_value=0.00001,
                value=1.09500,
                format="%.5f"
            )

            position_max_risk = demo_balance * 0.01

            position_risk_input = st.number_input(
                "Amount to Risk ($)",
                min_value=0.01,
                value=10.0
            )

            position_risk = min(
                position_risk_input,
                position_max_risk
            )

            if position_risk_input > position_max_risk:
                st.warning(
                    f"Risk reduced to your 1% maximum: "
                    f"${position_max_risk:.2f}"
                )

            st.info(
                f"Maximum permitted risk: ${position_max_risk:.2f}"
            )

            stop_distance = abs(position_entry - position_stop)

            if stop_distance > 0:
                position_units = position_risk / stop_distance
                lot_size = position_units / 100000

                st.metric("Position Size (Units)", f"{position_units:,.0f}")
                st.metric("Estimated Lot Size", f"{lot_size:.4f}")

            else:
                 st.warning("Entry price and stop-loss must be different.")
        
            st.subheader("Automatic Demo Analysis")
            
        
            if st.button("Analyse All Markets"):

                pairs = ["EUR/USD", "GBP/USD", "USD/JPY"]
                auto_demo_trading = False
                auto_trade_score_limit = 80
                auto_trade_units = 1000
                for pair in pairs:

                    prices, error = get_historical_prices(pair)

                    st.write(f"### {pair}")

                    if error:
                        st.error(f"Could not analyse {pair}: {error}")

                    else:
                        signal, reason, confidence, trend = analyse_market(prices)
                        analysis_col1, analysis_col2 = st.columns(2)

                        with analysis_col1:
                            st.metric("Trade Confidence", f"{confidence}%")

                        with analysis_col2:
                            st.metric("Market Trend", trend)
                        trade_score = 0

                        if signal == "BUY" and trend == "UPTREND":
                            trade_score += 40

                        elif signal == "SELL" and trend == "DOWNTREND":
                            trade_score += 40

                        if confidence >= 70:
                            trade_score += 30

                        elif confidence >= 50:
                            trade_score += 20

                        if trend in ["UPTREND", "DOWNTREND"]:
                            trade_score += 30

                        st.metric("AI Trade Score", f"{trade_score}/100")
                   
                        # Check daily loss limit
                        loss_check = supabase.table("demo_trades") \
                            .select("profit_loss, closed_at") \
                            .eq("user_id", user.id) \
                            .eq("status", "CLOSED") \
                            .execute()

                        check_date = get_lagos_date()

                        daily_closed = []

                        for trade in (loss_check.data or []):
                            closed_at = trade.get("closed_at")

                            if not closed_at:
                                continue

                            closed_dt = datetime.fromisoformat(
                                closed_at.replace("Z", "+00:00")
                            )

                            if closed_dt.tzinfo is None:
                                closed_dt = closed_dt.replace(
                                    tzinfo=ZoneInfo("Africa/Lagos")
                                )

                            closed_dt = closed_dt.astimezone(
                                ZoneInfo("Africa/Lagos")
                            )

                            if closed_dt.date() == check_date:
                                daily_closed.append(trade)

                        closed_loss_total = sum(
                            float(trade.get("profit_loss") or 0)
                            for trade in daily_closed
                        )

                        open_trade_profit_loss = 0.0
                        open_loss_data_available = True

                        current_open_trades = supabase.table("demo_trades") \
                            .select("currency_pair, direction, entry_price, trade_units, created_at") \
                            .eq("user_id", user.id) \
                            .eq("status", "OPEN") \
                            .execute()

                        for open_trade in (current_open_trades.data or []):
                        

                            live_prices, live_error = get_historical_prices(
                                open_trade["currency_pair"]
                            )

                            if live_error or not live_prices:
                                open_loss_data_available = False
                                continue

                            current_price = float(live_prices[-1])
                            entry = float(open_trade["entry_price"])
                            units = float(open_trade["trade_units"])

                            open_trade_profit_loss += calculate_profit_loss_usd(
                                open_trade["currency_pair"],
                                open_trade["direction"],
                                entry,
                                current_price,
                                units
                            )

                        daily_loss_total = (
                            closed_loss_total + open_trade_profit_loss
                        )

                    
                        # Calculate the 5% daily loss limit
                        daily_risk_snapshot = supabase.table(
                            "demo_daily_snapshots"
                        ).select("starting_equity").eq(
                            "user_id", user.id
                        ).eq(
                            "snapshot_date", check_date.isoformat()
                        ).limit(1).execute()

                        daily_starting_equity = 0.0

                        if daily_risk_snapshot.data:
                            daily_starting_equity = float(
                                daily_risk_snapshot.data[0]["starting_equity"] or 0
                            )

                        daily_loss_limit = daily_starting_equity * 0.05

                        # Check whether trading is already locked today
                        daily_lock_check = supabase.table(
                            "daily_trading_locks"
                        ).select("user_id").eq(
                            "user_id", user.id
                        ).eq(
                            "lock_date", check_date.isoformat()
                        ).execute()

                        daily_trading_locked = bool(
                            daily_lock_check.data
                        )

                        if (
                            open_loss_data_available
                            and daily_starting_equity > 0
                            and daily_loss_total <= -daily_loss_limit
                            and not daily_trading_locked
                        ):
                            supabase.table("daily_trading_locks").insert({
                                "user_id": user.id,
                                "lock_date": check_date.isoformat()
                            }).execute()

                            daily_trading_locked = True

                        if daily_trading_locked:
                            st.error(
                                "DAILY TRADING SHUTDOWN ACTIVE: "
                                "Your 5% daily loss limit has been reached. "
                                "New demo trades are locked until tomorrow."
                            )


                        # Keep trying to close trades while locked
                        if daily_trading_locked:
                            emergency_trades = supabase.table(
                                "demo_trades"
                            ).select("*").eq(
                                "user_id", user.id
                            ).eq(
                                "status", "OPEN"
                            ).execute()

                            for emergency_trade in (emergency_trades.data or []):
                                try:
                                    emergency_prices, emergency_error = get_historical_prices(
                                        emergency_trade["currency_pair"]
                                    )

                                    if emergency_error or not emergency_prices:
                                        st.warning(
                                            f"Could not close {emergency_trade['currency_pair']}. "
                                            "Market price unavailable."
                                        )
                                        continue

                                    emergency_price = float(emergency_prices[-1])
                                    emergency_entry = float(emergency_trade["entry_price"])
                                    emergency_units = float(emergency_trade["trade_units"])

                                    emergency_pl = calculate_profit_loss_usd(
                                        emergency_trade["currency_pair"],
                                        emergency_trade["direction"],
                                        emergency_entry,
                                        emergency_price,
                                        emergency_units
                                    )

                                    supabase.table("demo_trades").update({
                                        "exit_price": emergency_price,
                                        "profit_loss": emergency_pl,
                                        "status": "CLOSED",
                                        "closed_at": get_lagos_now().isoformat()
                                    }).eq(
                                        "id", emergency_trade["id"]
                                    ).eq(
                                        "user_id", user.id
                                    ).eq(
                                        "status", "OPEN"
                                    ).execute()
                                except Exception as e:
                                    st.error(
                                        f"Emergency closing error: {e}"
                                    )

                        if not open_loss_data_available:
                            st.warning(
                                "Cannot verify losses on open trades. "
                                "Automatic demo entries are paused until market data is available."
                            )
                        elif daily_starting_equity <= 0:
                            st.error(
                                "Daily starting demo equity is unavailable. "
                                "Automatic demo entries are paused."
                            )
                        elif daily_loss_total <= -daily_loss_limit:
                            st.error(
                                f"Daily loss limit reached (5% = ${daily_loss_limit:,.2f}). "
                                "Automatic demo entries are paused."
                            )
                        # Calculate current demo balance for risk sizing
                        risk_closed_trades = supabase.table(
                            "demo_trades"
                        ).select("profit_loss").eq(
                            "user_id", user.id
                        ).eq(
                            "status", "CLOSED"
                        ).execute()

                        risk_total_profit = sum(
                            float(item.get("profit_loss") or 0)
                            for item in (risk_closed_trades.data or [])
                        )

                        risk_demo_balance = 1000.0 + risk_total_profit

                        # Maximum risk: 1% of demo balance
                        if risk_demo_balance <= 0:
                            risk_amount = 0.0
                            st.error(
                                "Demo balance is zero or negative. "
                                "Automatic demo entries are disabled."
                            )
                        else:
                            risk_amount = risk_demo_balance * 0.01       
                        # Automatic Demo Trade Execution
                    
                        if (
                            False
                            and open_loss_data_available
                            and not daily_trading_locked
                            and daily_starting_equity > 0
                            and daily_loss_total > -daily_loss_limit
                            and risk_amount > 0
                            and trade_score >= 80
                            and signal in ["BUY", "SELL"]
                            and trend in ["UPTREND", "DOWNTREND"]
                        ):
                            try:
                                latest_price = float(prices[-1])

                                existing_trade = supabase.table("demo_trades") \
                                    .select("id") \
                                    .eq("user_id", user.id) \
                                    .eq("currency_pair", pair) \
                                    .eq("status", "OPEN") \
                                    .execute()

                                open_positions_result = supabase.table(
                                    "demo_trades"
                                ).select("id").eq(
                                    "user_id", user.id
                                ).eq(
                                    "status", "OPEN"
                                ).execute()

                                total_open_positions = len(
                                    open_positions_result.data or []
                                )

                                if total_open_positions >= 3:
                                    st.warning(
                                        "Maximum of 3 open demo positions reached. "
                                        "No additional demo trade will be opened."
                                    )

                                elif existing_trade.data:
                                    st.info(
                                        f"An open demo trade already exists for {pair}."
                                    )


                                else:
                                    stop_loss_price = (
                                        latest_price * 0.995
                                        if signal == "BUY"
                                        else latest_price * 1.005
                                    )

                                    take_profit_price = (
                                        latest_price * 1.010
                                        if signal == "BUY"
                                        else latest_price * 0.990
                                    )

                                    stop_distance = abs(
                                        latest_price - stop_loss_price
                                    )

                                    if pair.endswith("/JPY"):
                                        risk_per_unit = (
                                            stop_distance / stop_loss_price
                                        )
                                    else:
                                        risk_per_unit = stop_distance

                                    if risk_per_unit <= 0 or risk_amount <= 0:
                                        raise ValueError(
                                            "Invalid risk or stop-loss calculation."
                                        )

                                    calculated_units = int(
                                        risk_amount / risk_per_unit
                                    )

                                    if calculated_units < 1:
                                        raise ValueError(
                                            "Calculated trade size is too small."
                                        )
                                    supabase.table("demo_trades").insert({
                                        "user_id": user.id,
                                        "currency_pair": pair,
                                        "direction": signal,
                                        "entry_price": latest_price,
                                        "trade_units": calculated_units,
                                        "stop_loss": stop_loss_price,
                                        "take_profit": take_profit_price,
                                        "status": "OPEN"
                                    }).execute()

                                    st.success(
                                        f"Automatic demo {signal} trade opened for {pair} "
                                        f"at {latest_price}!"
                                    )

                            except Exception as e:
                                st.error(
                                    f"Automatic demo trade error for {pair}: {e}"
                                )
                        if trade_score >= 80 and signal == "BUY":
                            st.success("🚨 AI ALERT: Strong BUY opportunity detected!")

                        elif trade_score >= 80 and signal == "SELL":
                              st.error("🚨 AI ALERT: Strong SELL opportunity detected!")

                        elif trade_score < 60:
                            st.warning("⚠️ AI ALERT: Weak trading setup. Be patient.")

                        else:
                            st.info("ℹ️ AI ALERT: Moderate trading setup.")
                        if trade_score >= 80:
                            st.success("Strong Trading Setup")

                        elif trade_score >= 60:
                            st.info("Moderate Trading Setup")

                        else:
                            st.warning("Weak Trading Setup")
                        if signal == "BUY" and trend == "UPTREND" and confidence >= 70:
                            st.success("AI Recommendation: Strong BUY setup for demo testing.")

                        elif signal == "SELL" and trend == "DOWNTREND" and confidence >= 70:
                            st.error("AI Recommendation: Strong SELL setup for demo testing.")

                        elif signal == "HOLD":
                            st.warning("AI Recommendation: Wait. No clear trading opportunity.")

                        else:
                            st.info("AI Recommendation: Weak setup. Wait for better market conditions.")
                        st.info(f"Analysis: {reason}")

                        if signal == "BUY":
                            st.success(f"{pair}: BUY")

                        elif signal == "SELL":
                            st.error(f"{pair}: SELL")

                        else:
                            st.warning(f"{pair}: HOLD")

                        try:
                            supabase.table("trading_history").insert({
                                "user_id": user.id,
                                "currency_pair": pair,
                                "signal": signal
                            }).execute()

                            st.success("Signal saved to trading history!")

                        except Exception as e:
                            st.error(f"Could not save signal: {e}")
                        
        if selected_page == "History": 
            st.subheader("Your Trading History")

            try:
                history = supabase.table("trading_history") \
                    .select("currency_pair, signal, created_at") \
                    .eq("user_id", user.id) \
                    .order("created_at", desc=True) \
                    .execute()

                if history.data:
                    history_col1, history_col2 = st.columns(2)

                    with history_col1:
                        st.metric("Total AI Signals", len(history.data))

                    with history_col2:
                        buy_signals = sum(
                            1 for item in history.data
                            if item.get("signal") == "BUY"
                        )
                        st.metric("BUY Signals", buy_signals)

                    st.dataframe(
                       history.data,
                       use_container_width=True,
                       hide_index=True
                    )
                else:
                    st.info("No trading history yet.")

            except Exception as e:
                st.error(f"Could not load trading history: {e}")
            
            st.subheader("Demo Trade History")

            try:
                demo_history = supabase.table("demo_trades") \
                    .select("*") \
                    .eq("user_id", user.id) \
                    .order("created_at", desc=True) \
                    .execute()
                all_trades = demo_history.data or []

                closed_trades = [
                    trade for trade in all_trades
                    if trade.get("status") == "CLOSED"
                ]

                winning_trades = [
                    trade for trade in closed_trades
                    if float(trade.get("profit_loss") or 0) > 0
                ]

                total_profit_loss = sum(
                    float(trade.get("profit_loss") or 0)
                    for trade in closed_trades
                )

                win_rate = (
                    len(winning_trades) / len(closed_trades) * 100
                    if closed_trades else 0
                )

                st.subheader("AI Trading Journal")
                journal_col1, journal_col2, journal_col3, journal_col4 = st.columns(4)

                with journal_col1:
                    st.metric("Total Closed Trades", len(closed_trades))

                with journal_col2:
                    st.metric("Winning Trades", len(winning_trades))

                with journal_col3:
                    st.metric("Win Rate", f"{win_rate:.1f}%")

                with journal_col4:
                    st.metric("Total Profit/Loss", f"${total_profit_loss:.2f}")
                st.subheader("AI Strategy Learning")
                st.subheader("BUY/SELL Performance Analysis")

                if closed_trades:
                    pair_results = {}

                    for trade in closed_trades:
                        pair = trade.get("currency_pair")
                        profit = float(trade.get("profit_loss") or 0)

                        if pair not in pair_results:
                            pair_results[pair] = 0

                        pair_results[pair] += profit

                    best_pair = max(pair_results, key=pair_results.get)

                    st.markdown(
                        f"""
                        <div style="
                           background-color: #E8F7EE;
                           color: #14532D;
                           padding: 15px;
                           border: 1px solid #9AD5AE;
                           border-radius: 10px;
                           font-weight: bold;
                           font-size: 17px;
                       ">
                           Best Performing Forex Pair: {best_pair}
                       </div>
                       """,
                        unsafe_allow_html=True
                    )

                    st.write("Performance by Currency Pair:")

                    for pair, profit in pair_results.items():
                      st.write(f"{pair}: ${profit:.2f}")

                else:
                    st.info("Close some demo trades before strategy learning can begin.")

                buy_trades = [
                    trade for trade in closed_trades
                    if trade.get("direction") == "BUY"
                ]

                sell_trades = [
                    trade for trade in closed_trades
                    if trade.get("direction") == "SELL"
                ]

                winning_buys = [
                    trade for trade in buy_trades
                    if float(trade.get("profit_loss") or 0) > 0
                ]

                winning_sells = [
                    trade for trade in sell_trades
                    if float(trade.get("profit_loss") or 0) > 0
                ]

                buy_win_rate = (
                    len(winning_buys) / len(buy_trades) * 100
                    if buy_trades else 0
                )

                sell_win_rate = (
                    len(winning_sells) / len(sell_trades) * 100
                    if sell_trades else 0
                )
                performance_col1, performance_col2, performance_col3, performance_col4 = st.columns(4)

                with performance_col1:
                    st.metric("Total BUY Trades", len(buy_trades))

                with performance_col2:
                    st.metric("Total SELL Trades", len(sell_trades))

                with performance_col3:
                    st.metric("BUY Win Rate", f"{buy_win_rate:.1f}%")

                with performance_col4:
                    st.metric("SELL Win Rate", f"{sell_win_rate:.1f}%")
            
                if demo_history.data:
                    display_trades = [
                        {
                            key: value
                            for key, value in trade.items()
                            if key not in ["id", "user_id"]
                        }
                        for trade in demo_history.data
                    ]

                    st.dataframe(
                        display_trades,
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.info("No demo trades recorded yet.")

            except Exception as e:
                st.error(f"Could not load demo trade history: {e}")

        if selected_page == "Support":
            st.title("🆘 Support Center")
            st.caption("Get help with using AI Forex Trader.")

            st.subheader("Frequently Asked Questions")

            with st.expander("How do I connect my Exness account?"):
                st.write(
                    "Open Settings, enter your Exness Account ID, "
                    "API Key and Private Key, then tap Save Exness Credentials."
                )

            with st.expander("How do I use the AI Trading page?"):
                st.write(
                    "Open AI Trading to use the demo simulator, "
                    "risk calculators and market analysis tools."
                )

            with st.expander("Does the app trade automatically?"):
                st.write(
                    "Automatic trading is disabled by default. "
                    "Do not enable it until you are ready and have checked "
                    "that your demo account and instruments are available."
                )

            with st.expander("Is my Exness information protected?"):
                st.write(
                    "Your Exness credentials are encrypted before they are saved."
                )

            st.subheader("Need More Help?")
            st.info(
                "If you experience a problem, note the error message "
                "and contact the app support team."
            )
            st.subheader("📩 Contact Support")

            with st.form("support_contact_form"):
                support_subject = st.text_input(
                    "Subject",
                    placeholder="What do you need help with?"
                )

                support_message = st.text_area(
                    "Describe your problem",
                    placeholder="Write your message here..."
                )

                support_submit = st.form_submit_button(
                    "Send Support Message"
                )

                if support_submit:
                    if not support_subject.strip() or not support_message.strip():
                        st.warning("Please enter both a subject and a message.")
                    else:
                        try:
                            supabase.table("support_messages").insert({
                                "user_id": user.id,
                                "subject": support_subject.strip(),
                                "message": support_message.strip()
                            }).execute()

                            st.success("Your support message was sent successfully!")

                        except Exception as e:
                            st.error(f"Could not send support message: {e}")
            st.divider()
            st.subheader("📬 My Support Requests & Replies")

            try:
                my_support_result = supabase.table(
                    "support_messages"
                ).select(
                    "*"
                ).eq(
                    "user_id", user.id
                ).order(
                    "created_at", desc=True
                ).execute()

                my_support_messages = my_support_result.data or []

                if my_support_messages:
                    for my_request in my_support_messages:
                        with st.expander(my_request["subject"]):
                            st.write("**Your Message:**")
                            st.write(my_request["message"])

                            if my_request.get("admin_reply"):
                                st.success("Admin has replied!")
                                st.write("**Admin Reply:**")
                                st.write(my_request["admin_reply"])
                                st.caption(
                                    f"Replied: {my_request.get('replied_at', 'Date unavailable')}"
                                )
                            else:
                                st.warning("Awaiting admin response.")
                else:
                    st.info("You have not submitted any support requests yet.")

            except Exception as e:
                st.error(f"Could not load your support requests: {e}")
            if user_role == "admin":
                st.divider()
                st.title("🔐 Admin Support Inbox")

                try:
                    support_result = supabase.table(
                        "support_messages"
                    ).select(
                        "*"
                    ).order(
                        "created_at", desc=True
                    ).execute()

                    support_requests = support_result.data or []

                    st.write(
                        f"Total support messages: {len(support_requests)}"
                    )

                    if support_requests:
                        for request in support_requests:
                            with st.expander(request["subject"]):
                             if request.get("admin_reply"):
                                st.success("Status: REPLIED")
                             else:
                                st.warning("Status: PENDING")
                                st.write("**Message:**")
                                st.write(request["message"])
                                st.write("**User ID:**")
                                st.write(request["user_id"])
                                st.write("**Submitted:**")
                                st.write(request["created_at"])

                                st.divider()
                                st.write("**Admin Reply**")

                                reply_text = st.text_area(
                                    "Write your reply",
                                    value=request.get("admin_reply") or "",
                                    key=f"reply_{request['id']}"
                                )

                                if st.button(
                                    "Send Reply",
                                    key=f"send_reply_{request['id']}"
                                ):
                                    if not reply_text.strip():
                                        st.warning("Please write a reply first.")
                                    else:
                                        try:
                                            from datetime import datetime, timezone

                                            supabase.table(
                                                "support_messages"
                                            ).update({
                                                "admin_reply": reply_text.strip(),
                                                "replied_at": datetime.now(
                                                    timezone.utc
                                                ).isoformat()
                                            }).eq(
                                                "id", request["id"]
                                            ).execute()

                                            st.success("Reply saved successfully!")
                                            st.rerun()

                                        except Exception as e:
                                            st.error(
                                                f"Could not save reply: {e}"
                                            )
                    else:
                        st.info("No support messages yet.")

                except Exception as e:
                    st.error(f"Could not load support messages: {e}")
                        
        if st.button("Logout"):
            supabase.auth.sign_out()
            st.session_state.user = None
            st.rerun()

    except Exception as e:
        st.error(f"Session check error: {e}")
        
 # EXNESS READ-ONLY CONNECTION TEST






if st.session_state.user is not None and st.button("Test Exness Read-Only Connection"):

    try:
        saved_credentials = supabase.table(
            "user_exness_credentials"
        ).select(
            "account_id"
        ).eq(
            "user_id", user.id
        ).not_.is_(
            "account_id", "null"
        ).limit(1).execute()

        account_id = ""

        if saved_credentials.data:
            account_id = str(
                saved_credentials.data[0].get("account_id") or ""
            ).strip()

        st.write("Saved Account ID length:", len(account_id))
        st.write("Saved Account ID contains digits only:", account_id.isdigit())
        if not account_id:
            raise ValueError("Please enter your Exness Account ID.")
        account_id = account_id.lstrip("#").strip()
        st.write("Account ID length:", len(account_id))
        st.write("Account ID contains digits only:", account_id.isdigit())
        if not re.fullmatch(r"[1-9][0-9]*", account_id):
            raise ValueError("Invalid Exness account number.")

        gateway = st.secrets[
            "EXN_DISCOVERY_BASE_URL"
        ].rstrip("/")

        with st.spinner("Connecting securely to Exness..."):

            discovery = exness_get_request(
                gateway,
                f"/v1/trading/access-point?account_id={account_id}",
                account_id
            )

            access_point = discovery.get("access_point")

            st.session_state.exness_access_point = access_point
            st.session_state.exness_account_id = account_id

            if not access_point:
                raise ValueError(
                    "Exness did not return an account Access Point."
            )

            account_data = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/account",
                account_id
            )
            st.write("EXNESS ACCOUNT DETAILS:", account_data)
            if account_data.get("is_demo") is not True:
                raise ValueError(
                    "SAFETY STOP: This is not a confirmed demo account. Trading is blocked."
            )
            instruments_data = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments?tradable_only=true",
                account_id
            )
            nzdusd_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/NZDUSD/conditions",
                account_id
            )
            audusd_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/AUDUSD/conditions",
                account_id
            )
            usdchf_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/USDCHF/conditions",
                account_id
            )
            usdcad_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/USDCAD/conditions",
                account_id
            )
            usdjpy_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/USDJPY/conditions",
                account_id
            )
            gbpusd_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/GBPUSD/conditions",
                account_id
            )
            eurusd_conditions = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/configuration/accounts/{account_id}/instruments/EURUSD/conditions",
                account_id
            )
            st.write("EURUSD conditions:", eurusd_conditions)
            st.write("EURUSD trading sessions:", eurusd_conditions.get("trade_sessions"))
            snapshot_data = exness_get_request(
                access_point.rstrip("/"),
                f"/v1/trading/accounts/{account_id}/snapshot",
                account_id
            )
            st.session_state.exness_account_data = account_data

            st.session_state.exness_snapshot_data = snapshot_data

            st.session_state.exness_instrument_conditions = {
                "EURUSD": eurusd_conditions,
                "GBPUSD": gbpusd_conditions,
                "USDJPY": usdjpy_conditions,
                "NZDUSD": nzdusd_conditions,
                "AUDUSD": audusd_conditions,
                "USDCHF": usdchf_conditions,
                "USDCAD": usdcad_conditions
            }
            if "exness_balance" not in st.session_state:
                st.session_state.exness_balance = None

            if "exness_equity" not in st.session_state:
                st.session_state.exness_equity = None

            if "exness_margin" not in st.session_state:
                st.session_state.exness_margin = None
            if "exness_floating_pnl" not in st.session_state:
                st.session_state.exness_floating_pnl = 0.0

            if "exness_daily_pnl" not in st.session_state:
                st.session_state.exness_daily_pnl = 0.0
            snapshot = snapshot_data.get(
                "snapshot", snapshot_data
            )
            exness_positions = snapshot.get("positions", [])

            st.session_state.exness_positions = exness_positions

            st.session_state.exness_open_position_count = len(
                exness_positions
            )

            account_state = snapshot.get(
                "account_state", {}
            )
            st.session_state.exness_positions = snapshot.get("positions", [])
            st.session_state.exness_balance = account_state.get("balance")
            st.session_state.exness_equity = account_state.get("equity")
            st.session_state.exness_margin = account_state.get("used_margin")
            from datetime import datetime
            from zoneinfo import ZoneInfo

            today = datetime.now(
                ZoneInfo("Africa/Lagos")
            ).date()

            daily_snapshot = supabase.table(
                "exness_daily_snapshots"
            ).select("*").eq(
                "user_id", user.id
            ).eq(
                "snapshot_date", today.isoformat()
            ).execute()

            if not daily_snapshot.data:
                supabase.table("exness_daily_snapshots").insert({
                    "user_id": user.id,
                    "snapshot_date": today.isoformat(),
                    "starting_equity": float(account_state.get("equity", 0))
                }).execute()

                daily_starting_equity = float(account_state.get("equity", 0))
            else:
                daily_starting_equity = float(
                    daily_snapshot.data[0]["starting_equity"]
                )
            if daily_starting_equity <= 0:
                daily_starting_equity = float(
                    account_state.get("equity", 0)
                )

                supabase.table(
                    "exness_daily_snapshots"
                ).update({
                    "starting_equity": daily_starting_equity
                }).eq(
                    "user_id", user.id
                ).eq(
                    "snapshot_date", today.isoformat()
                ).execute()
            st.session_state.exness_daily_pnl = (
                float(account_state.get("equity", 0))
                - daily_starting_equity
            )
            st.session_state.exness_daily_starting_equity = (
                daily_starting_equity
            )
            supabase.table(
                "exness_daily_snapshots"
            ).update({
                "ending_equity": float(account_state.get("equity", 0)),
                "daily_pnl": float(st.session_state.exness_daily_pnl)
            }).eq(
                "user_id", user.id
            ).eq(
                "snapshot_date", today.isoformat()
            ).execute()
            st.session_state.exness_floating_pnl = (
                float(account_state.get("equity", 0))
                - float(account_state.get("balance", 0))
            )
            if st.session_state.exness_balance is None:
                raise ValueError(
                    "Exness did not return an account balance."
            )
            supabase.table("exness_account_snapshots").upsert({
                "user_id": user.id,
                "balance": float(st.session_state.exness_balance),
                "equity": float(st.session_state.exness_equity),
                "used_margin": float(st.session_state.exness_margin or 0),
                "floating_pnl": float(st.session_state.exness_floating_pnl),
                "updated_at": get_lagos_now().isoformat()
            }, on_conflict="user_id").execute()

            st.success("Exness read-only connection successful!")
            # Test Exness safety checks only - NO ORDERS
            try:
                exness_check_order_safety(
                    account_data,
                    snapshot_data,
                    gbpusd_conditions,
                    "0.01",
                    "1.09000",
                    "1.10000",
                    "buy",
                    safety_test_mode=True,
                    instrument="GBPUSD"
                )

                st.success(
                    "Exness safety test passed."
                )

            except Exception as safety_error:
                st.warning(
                    f"Safety test result: {safety_error}"
                )

            st.write("Account details:")
            st.json(account_data)
            st.write(
                "Exness Account Status:",
                account_data.get("settings", {}).get("account_status")
            )
            st.write("Exness Account Snapshot:")
            st.json(snapshot_data)
            st.write("Available Exness Instruments:")
            st.json(instruments_data)
            st.write("EUR/USD Trading Conditions:")
            st.json(eurusd_conditions)
            st.write("GBP/USD Trading Conditions:")
            st.json(gbpusd_conditions)
            st.write("USD/JPY Trading Conditions:")
            st.json(usdjpy_conditions)
            st.write("USD/CAD Trading Conditions:")
            st.json(usdcad_conditions)
            st.write("USD/CHF Trading Conditions:")
            st.json(usdchf_conditions)
            st.write("AUD/USD Trading Conditions:")
            st.json(audusd_conditions)
            st.write("NZD/USD Trading Conditions:")
            st.json(nzdusd_conditions)

            # st.rerun()

    except Exception as e:
        st.error(f"Exness connection failed: {e}")


# EXNESS SERVER EVENTS TEST
if st.button("🔌 Test Exness Server Events"):
    saved_host = st.session_state.get("exness_access_point")
    saved_account = st.session_state.get("exness_account_id")

    if not saved_host or not saved_account:
        st.warning("Please connect your Exness account first.")
    else:
        try:
            event_result = exness_test_server_events(
                saved_host,
                saved_account
            )

            st.success("Exness Server Events connected.")
            st.json(event_result)

        except Exception as e:
            st.error(f"Server Events test failed: {e}")
if st.button("Test Order Preparation - No Trade"):
    try:
        test_payload = exness_prepare_order(
            "GBPUSD",
            "buy",
            "0.01",
            "1.09000",
            "1.12000"
        )

        st.success("Test payload prepared successfully.")
        st.json(test_payload)

    except Exception as e:
        st.error(f"Order preparation test failed: {e}")
