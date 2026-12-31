import asyncio
import base64
import json
import logging
import math
import os
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from fastapi import FastAPI, HTTPException

# ---------------------------------------------------------------------------
# Logging (stdout so Render captures actionable events only)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] sniper: %(message)s",
)
logger = logging.getLogger("sniper")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
def _env_bool(k: str, d: bool = False) -> bool:
    return os.getenv(k, str(d)).strip().lower() in ("1", "true", "yes", "on")

def _env_float(k: str, d: float) -> float:
    try:
        return float(os.getenv(k, d))
    except Exception:
        return d

def _env_int(k: str, d: int) -> int:
    try:
        return int(os.getenv(k, d))
    except Exception:
        return d

ENV = os.getenv("KALSHI_ENV", "demo").strip().lower()  # "demo" or "prod"
BASE_URL = (
    "https://external-api.kalshi.com"
    if ENV == "prod"
    else "https://external-api.demo.kalshi.co"
)
DEFAULT_READ_URL = (
    "https://external-api-read.kalshi.com"
    if ENV == "prod"
    else "https://external-api-read.demo.kalshi.co"
)
READ_URL = os.getenv("KALSHI_READ_URL", DEFAULT_READ_URL).rstrip("/")
if READ_URL == BASE_URL:
    logger.warning("READ_URL matches BASE_URL (%s); prefer separate read host", READ_URL)

API_KEY_ID = os.getenv("KALSHI_API_KEY_ID", "").strip()
PRIVATE_KEY_PEM = os.getenv("KALSHI_PRIVATE_KEY_PEM", "").replace("\\n", "\n").strip()
CONTROL_TOKEN = os.getenv("CONTROL_TOKEN", "").strip()
LOG_PATH = os.getenv("TRADE_LOG_PATH", "trade_log.jsonl").strip()
SIGNED_READS = _env_bool("SIGNED_READS", True)

CFG = {
    "AUTO_ARM": _env_bool("AUTO_ARM", False),
    "DRY_RUN": _env_bool("DRY_RUN", True),
    "SERIES_TICKER": os.getenv("SERIES_TICKER", "KXBTC15M").strip(),
    "POLL_SECONDS": _env_float("POLL_SECONDS", 1.0),
    "MARKET_CACHE_TTL_S": _env_float("MARKET_CACHE_TTL_S", 5.0),
    "MAX_ORDERBOOK_AGE_S": _env_float("MAX_ORDERBOOK_AGE_S", 3.0),
    "BALANCE_POLL_INTERVAL_S": _env_float("BALANCE_POLL_INTERVAL_S", 30.0),
    # Budget & narrow entry bounds
    "MAX_COST_DOLLARS": _env_float("MAX_COST_DOLLARS", 0.30),
    "ENTRY_MIN_DOLLARS": _env_float("ENTRY_MIN_DOLLARS", 0.97),
    "ENTRY_MAX_DOLLARS": _env_float("ENTRY_MAX_DOLLARS", 0.998),
    "ENTRY_MIN_SECS": _env_float("ENTRY_MIN_SECS", 1.0),
    "ENTRY_MAX_SECS": _env_float("ENTRY_MAX_SECS", 240.0),
    # Retries & automated take-profit exit
    "IOC_MAX_ATTEMPTS": _env_int("IOC_MAX_ATTEMPTS", 4),
    "IOC_RETRY_DELAY_S": _env_float("IOC_RETRY_DELAY_S", 0.25),
    "ORDER_400_COOLDOWN_S": _env_float("ORDER_400_COOLDOWN_S", 60.0),
    "TAKE_PROFIT_PRICE": _env_float("TAKE_PROFIT_PRICE", 0.997),
    # Trap / chaos filters
    "MIN_CUSHION_USD": _env_float("MIN_CUSHION_USD", 50.0),
    "MAX_SPOT_DIVERGENCE_USD": _env_float("MAX_SPOT_DIVERGENCE_USD", 35.0),
    "MIN_TOP_DEPTH": _env_float("MIN_TOP_DEPTH", 5.0),
    "MAX_ADVERSE_VEL_USD_PER_S": _env_float("MAX_ADVERSE_VEL_USD_PER_S", -3.0),
    "MAX_SIGMA_PER_SQRT_S": _env_float("MAX_SIGMA_PER_SQRT_S", 0.00035),
    # Bot-only realized daily loss safety (ignores manual trades)
    "MAX_DAILY_LOSS_DOLLARS": _env_float("MAX_DAILY_LOSS_DOLLARS", 2.00),
}

# ---------------------------------------------------------------------------
# Auth Signing (Ed25519 or RSA-PSS SHA-256)
# ---------------------------------------------------------------------------
def load_private_key():
    if not PRIVATE_KEY_PEM:
        return None
    return serialization.load_pem_private_key(PRIVATE_KEY_PEM.encode("utf-8"), password=None)

PRIVATE_KEY = load_private_key()

def kalshi_headers(method: str, path: str) -> dict:
    if not API_KEY_ID or PRIVATE_KEY is None:
        return {}
    ts_ms = str(int(time.time() * 1000))
    sign_path = path.split("?")[0]
    msg = f"{ts_ms}{method.upper()}{sign_path}".encode("utf-8")
    if isinstance(PRIVATE_KEY, ed25519.Ed25519PrivateKey):
        sig = PRIVATE_KEY.sign(msg)
    elif isinstance(PRIVATE_KEY, rsa.RSAPrivateKey):
        sig = PRIVATE_KEY.sign(
            msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            hashes.SHA256(),
        )
    else:
        raise ValueError("Unsupported private key type")
    return {
        "KALSHI-ACCESS-KEY": API_KEY_ID,
        "KALSHI-ACCESS-TIMESTAMP": ts_ms,
        "KALSHI-ACCESS-SIGNATURE": base64.b64encode(sig).decode("utf-8"),
        "Content-Type": "application/json",
    }

def read_headers(path: str) -> dict:
    if not SIGNED_READS:
        return {}
    return kalshi_headers("GET", path)

def snap_price(
    price: float,
    step: float = 0.01,
    min_price: float = 0.01,
    max_price: float = 0.99,
) -> str:
    snapped = round(round(price / step) * step, 4)
    return f"{max(min_price, min(max_price, snapped)):.4f}"

# ---------------------------------------------------------------------------
# JSONL Trade & Outcome Logger
# ---------------------------------------------------------------------------
def _ensure_log_dir():
    parent = os.path.dirname(LOG_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)

def append_log(record: dict):
    record["logged_at"] = datetime.now(timezone.utc).isoformat()
    try:
        _ensure_log_dir()
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
            f.flush()
    except Exception as exc:
        logger.warning("LOG_WRITE_ERR %s: %s", type(exc).__name__, exc)

def read_stats() -> dict:
    if not os.path.exists(LOG_PATH):
        return {
            "total_entries": 0,
            "settled": 0,
            "pending": 0,
            "wins": 0,
            "losses": 0,
            "win_rate_pct": 0.0,
            "tp_placed": 0,
            "recent": [],
        }
    entries = {}
    outcomes = {}
    tp_orders = {}
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                ticker = rec.get("ticker")
                if rec.get("event") == "entry" and ticker:
                    entries[ticker] = rec
                elif rec.get("event") == "settlement" and ticker:
                    outcomes[ticker] = rec
                elif rec.get("event") == "take_profit_placed" and ticker:
                    tp_orders[ticker] = rec
    except Exception as exc:
        logger.warning("LOG_READ_ERR %s: %s", type(exc).__name__, exc)

    wins = sum(1 for t, o in outcomes.items() if t in entries and o.get("outcome") == "win")
    losses = sum(1 for t, o in outcomes.items() if t in entries and o.get("outcome") == "loss")
    settled = wins + losses
    win_rate = (wins / settled * 100.0) if settled > 0 else 0.0

    recent = []
    for t in list(entries.keys())[-20:]:
        row = dict(entries[t])
        if t in outcomes:
            row["outcome"] = outcomes[t].get("outcome")
            row["settled_result"] = outcomes[t].get("result")
            row["realized_pnl"] = outcomes[t].get("realized_pnl")
        elif t in tp_orders:
            row["outcome"] = "tp_placed"
            row["tp_order_id"] = tp_orders[t].get("tp_order_id")
        else:
            row["outcome"] = "pending"
        recent.append(row)

    return {
        "total_entries": len(entries),
        "settled": settled,
        "pending": len(entries) - settled,
        "wins": wins,
        "losses": losses,
        "win_rate_pct": round(win_rate, 2),
        "tp_placed": len(tp_orders),
        "recent": recent[::-1],
    }

# ---------------------------------------------------------------------------
# State & Telemetry
# ---------------------------------------------------------------------------
STATE = {
    "armed": CFG["AUTO_ARM"],
    "killed": False,
    "entered_tickers": set(),
    "entry_meta": {},  # ticker -> {"ask": float, "filled_count": float}
    "bot_positions": {},  # ticker -> remaining bot-owned contract count
    "order_400_cooldowns": {},  # (ticker, side) -> monotonic expiry
    "pending_settlements": {},
    "tp_orders": {},
    "trades_today": 0,
    "bot_realized_pnl_today": 0.0,
    "pnl_day": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    "last_balance_dollars": None,
    "last_balance_fetched_at": 0.0,
    "balance_dirty": True,
    "balance_backoff_until": 0.0,
    "orderbook_backoff_until": 0.0,
    "settlement_backoff_until": 0.0,
    "last_orderbook": None,
    "last_orderbook_at": 0.0,
    "last_429_log_at": 0.0,
    "last_error_log_at": 0.0,
    "last_settlement_err_log_at": 0.0,
    "last_decision": "booted",
    "last_signal": {},
    "last_skip": None,
    "recent_skips": deque(maxlen=50),
    "consecutive_errors": 0,
    "spot_history": deque(maxlen=120),
    "cached_market": None,
    "cached_market_close_ts": None,
    "cached_market_fetched_at": 0.0,
    "market_429_count": 0,
    "orderbook_429_count": 0,
    "settlement_429_count": 0,
    "market_from_cache": False,
}

def _roll_pnl_day_if_needed():
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if STATE["pnl_day"] != today_utc:
        STATE["pnl_day"] = today_utc
        STATE["bot_realized_pnl_today"] = 0.0
        STATE["trades_today"] = 0

def hydrate_state_from_log():
    if not os.path.exists(LOG_PATH):
        return
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    STATE["pnl_day"] = today_utc
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                ev = rec.get("event")
                ticker = rec.get("ticker")
                logged_at = str(rec.get("logged_at") or "")
                if ev == "entry" and ticker:
                    STATE["entered_tickers"].add(ticker)
                    side = rec.get("side")
                    if side in ("yes", "no"):
                        STATE["pending_settlements"][ticker] = side
                    filled = float(rec.get("filled_count") or 0.0)
                    STATE["entry_meta"][ticker] = {
                        "ask": float(rec.get("ask") or 0.0),
                        "filled_count": filled,
                    }
                    STATE["bot_positions"][ticker] = round(
                        STATE["bot_positions"].get(ticker, 0.0) + filled, 2
                    )
                    if logged_at.startswith(today_utc):
                        STATE["trades_today"] += 1
                elif ev == "settlement" and ticker:
                    STATE["pending_settlements"].pop(ticker, None)
                    STATE["bot_positions"].pop(ticker, None)
                    if logged_at.startswith(today_utc) and rec.get("realized_pnl") is not None:
                        try:
                            STATE["bot_realized_pnl_today"] = round(
                                STATE["bot_realized_pnl_today"] + float(rec["realized_pnl"]), 4
                            )
                        except Exception:
                            pass
                elif ev == "take_profit_placed" and ticker and rec.get("tp_order_id"):
                    STATE["tp_orders"][ticker] = rec["tp_order_id"]
                    tp_qty = float(rec.get("count") or 0.0)
                    if tp_qty > 0 and ticker in STATE["bot_positions"]:
                        STATE["bot_positions"][ticker] = round(
                            max(0.0, STATE["bot_positions"][ticker] - tp_qty), 2
                        )
    except Exception as exc:
        logger.warning("STATE_HYDRATE_ERR %s: %s", type(exc).__name__, exc)

def log_throttled(kind: str, msg: str, interval_s: float = 30.0):
    now = time.monotonic()
    key = f"last_{kind}_log_at"
    if now - STATE.get(key, 0.0) >= interval_s:
        STATE[key] = now
        logger.warning("%s %s", kind.upper(), msg)

def record_skip(ticker: Optional[str], secs_left: Optional[float], reason: str, **detail) -> str:
    entry = {
        "ticker": ticker,
        "secs_left": round(secs_left, 1) if isinstance(secs_left, (int, float)) else None,
        "reason": reason,
        "detail": detail,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    STATE["last_skip"] = entry
    STATE["recent_skips"].append(entry)
    return reason

def _retry_after_seconds(resp: Optional[httpx.Response], default_s: float, min_s: float = 0.5, max_s: float = 30.0) -> float:
    if resp is None:
        return default_s
    raw = resp.headers.get("Retry-After")
    if raw:
        try:
            return max(min_s, min(float(raw), max_s))
        except Exception:
            pass
    return min(default_s, 3.0)

def estimate_sigma_per_sqrt_s() -> float:
    hist = STATE["spot_history"]
    if len(hist) < 10:
        return 0.00012
    rets = []
    for (t0, p0), (t1, p1) in zip(hist, list(hist)[1:]):
        dt = t1 - t0
        if dt > 0.2 and p0 > 0 and p1 > 0:
            rets.append(math.log(p1 / p0) / math.sqrt(dt))
    if len(rets) < 5:
        return 0.00012
    mean = sum(rets) / len(rets)
    var = sum((r - mean) ** 2 for r in rets) / len(rets)
    return max(math.sqrt(var), 0.00004)

def estimate_spot_velocity(window_s: float = 10.0) -> float:
    hist = STATE["spot_history"]
    if len(hist) < 2:
        return 0.0
    now_t, now_p = hist[-1]
    for t, p in hist:
        if now_t - t <= window_s and now_t > t:
            return (now_p - p) / (now_t - t)
    return 0.0

# ---------------------------------------------------------------------------
# External Feeds & Kalshi API
# ---------------------------------------------------------------------------
async def fetch_spot(client: httpx.AsyncClient) -> tuple[float, float]:
    cb_res, kr_res = await asyncio.gather(
        client.get("https://api.coinbase.com/v2/prices/BTC-USD/spot", timeout=3.0),
        client.get("https://api.kraken.com/0/public/Ticker?pair=XBTUSD", timeout=3.0),
    )
    cb = float(cb_res.json()["data"]["amount"])
    kr = float(kr_res.json()["result"]["XXBTZUSD"]["c"][0])
    return cb, kr

def _parse_close_ts(market: dict) -> Optional[float]:
    close_ts = market.get("close_time") or market.get("expiration_time")
    if not close_ts:
        return None
    try:
        return datetime.fromisoformat(str(close_ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None

def _cached_market_if_valid(now_ts: float, allow_expired_ttl: bool = False) -> Optional[dict]:
    cached = STATE["cached_market"]
    close_ts = STATE["cached_market_close_ts"]
    if not cached or close_ts is None:
        STATE["market_from_cache"] = False
        return None
    secs_left = close_ts - now_ts
    min_floor = min(1.0, float(CFG["ENTRY_MIN_SECS"]))
    if secs_left < min_floor:
        STATE["cached_market"] = None
        STATE["cached_market_close_ts"] = None
        STATE["market_from_cache"] = False
        return None
    if not allow_expired_ttl and (now_ts - STATE["cached_market_fetched_at"]) > CFG["MARKET_CACHE_TTL_S"]:
        return None
    out = dict(cached)
    out["_secs_left"] = secs_left
    STATE["market_from_cache"] = True
    return out

async def fetch_active_market(client: httpx.AsyncClient) -> Optional[dict]:
    now_ts = time.time()
    fresh_cached = _cached_market_if_valid(now_ts, allow_expired_ttl=False)
    if fresh_cached is not None:
        return fresh_cached

    path = "/trade-api/v2/markets"
    try:
        res = await client.get(
            f"{READ_URL}{path}",
            params={"series_ticker": CFG["SERIES_TICKER"], "status": "open"},
            headers=read_headers(path),
            timeout=4.0,
        )
        if res.status_code == 429:
            STATE["market_429_count"] += 1
            log_throttled("429", "markets lookup throttled; using cached contract if live", 15.0)
            return _cached_market_if_valid(now_ts, allow_expired_ttl=True)
        res.raise_for_status()
    except httpx.HTTPStatusError as exc:
        if exc.response is not None and exc.response.status_code == 429:
            STATE["market_429_count"] += 1
            log_throttled("429", "markets lookup throttled; using cached contract if live", 15.0)
            return _cached_market_if_valid(now_ts, allow_expired_ttl=True)
        raise

    markets = res.json().get("markets", [])
    best = None
    best_secs = float("inf")
    best_close_ts = None
    min_floor = min(1.0, float(CFG["ENTRY_MIN_SECS"]))
    for m in markets:
        close_ts = _parse_close_ts(m)
        if close_ts is None:
            continue
        secs = close_ts - now_ts
        if secs >= min_floor and secs < best_secs:
            best_secs = secs
            best_close_ts = close_ts
            m["_secs_left"] = secs
            best = m

    if best is not None:
        STATE["cached_market"] = dict(best)
        STATE["cached_market_close_ts"] = best_close_ts
        STATE["cached_market_fetched_at"] = now_ts
        STATE["market_from_cache"] = False
        return best

    return _cached_market_if_valid(now_ts, allow_expired_ttl=True)

def _best_level(levels: list, want_highest: bool = True) -> tuple[float, float]:
    best_px, best_sz = 0.0, 0.0
    for row in levels or []:
        if not isinstance(row, (list, tuple)) or len(row) < 2:
            continue
        try:
            px = float(row[0])
            sz = float(row[1])
        except Exception:
            continue
        if sz <= 0:
            continue
        if best_px == 0.0 or (px > best_px if want_highest else px < best_px):
            best_px, best_sz = px, sz
    return best_px, best_sz

def _fresh_cached_orderbook(ticker: str, now_ts: float) -> Optional[dict]:
    cached_ob = STATE["last_orderbook"]
    if not cached_ob or cached_ob.get("_ticker") != ticker:
        return None
    if (now_ts - STATE["last_orderbook_at"]) > CFG["MAX_ORDERBOOK_AGE_S"]:
        return None
    return cached_ob

async def fetch_orderbook(client: httpx.AsyncClient, ticker: str) -> Optional[dict]:
    now = time.time()
    if now < STATE["orderbook_backoff_until"]:
        return _fresh_cached_orderbook(ticker, now)

    path = f"/trade-api/v2/markets/{ticker}/orderbook"
    try:
        res = await client.get(f"{READ_URL}{path}", headers=read_headers(path), timeout=3.0)
        if res.status_code == 429:
            STATE["orderbook_429_count"] += 1
            wait_s = _retry_after_seconds(res, 1.5, 0.5, 10.0)
            STATE["orderbook_backoff_until"] = time.time() + wait_s
            log_throttled("429", f"orderbook backoff {wait_s:.1f}s for {ticker}", 15.0)
            return _fresh_cached_orderbook(ticker, time.time())
        res.raise_for_status()
    except httpx.HTTPStatusError as exc:
        if exc.response is not None and exc.response.status_code == 429:
            STATE["orderbook_429_count"] += 1
            wait_s = _retry_after_seconds(exc.response, 1.5, 0.5, 10.0)
            STATE["orderbook_backoff_until"] = time.time() + wait_s
            log_throttled("429", f"orderbook backoff {wait_s:.1f}s for {ticker}", 15.0)
            return _fresh_cached_orderbook(ticker, time.time())
        raise

    ob = res.json().get("orderbook_fp", {})
    best_yes_bid, best_yes_bid_sz = _best_level(ob.get("yes_dollars", []), want_highest=True)
    best_no_bid, best_no_bid_sz = _best_level(ob.get("no_dollars", []), want_highest=True)
    parsed = {
        "_ticker": ticker,
        "best_yes_ask": round(1.0 - best_no_bid, 4) if best_no_bid > 0 else 1.0,
        "best_no_ask": round(1.0 - best_yes_bid, 4) if best_yes_bid > 0 else 1.0,
        "yes_ask_sz": best_no_bid_sz,
        "no_ask_sz": best_yes_bid_sz,
    }
    STATE["last_orderbook"] = parsed
    STATE["last_orderbook_at"] = time.time()
    return parsed

async def fetch_balance_dollars(client: httpx.AsyncClient, force: bool = False) -> Optional[float]:
    if not API_KEY_ID or PRIVATE_KEY is None:
        return None
    now = time.time()
    if now < STATE["balance_backoff_until"]:
        return STATE["last_balance_dollars"]
    due = (
        force
        or STATE["balance_dirty"]
        or STATE["last_balance_dollars"] is None
        or (now - STATE["last_balance_fetched_at"]) >= CFG["BALANCE_POLL_INTERVAL_S"]
    )
    if not due:
        return STATE["last_balance_dollars"]

    path = "/trade-api/v2/portfolio/balance"
    try:
        res = await client.get(f"{READ_URL}{path}", headers=kalshi_headers("GET", path), timeout=3.0)
        res.raise_for_status()
        data = res.json()
        bal = (
            float(data["balance_dollars"])
            if "balance_dollars" in data
            else float(data.get("balance", 0)) / 100.0
        )
        STATE["last_balance_dollars"] = bal
        STATE["last_balance_fetched_at"] = time.time()
        STATE["balance_dirty"] = False
        return bal
    except httpx.HTTPStatusError as e:
        if e.response is not None and e.response.status_code == 429:
            wait_s = _retry_after_seconds(e.response, 5.0, 2.0, 30.0)
            STATE["balance_backoff_until"] = time.time() + wait_s
            log_throttled("429", f"balance backoff {wait_s:.0f}s", 60.0)
            return STATE["last_balance_dollars"]
        raise

async def place_entry_with_retries(
    client: httpx.AsyncClient,
    ticker: str,
    outcome_side: str,
    ask_price: float,
    target_count: float,
) -> tuple[dict, float]:
    remaining = round(target_count, 2)
    total_filled = 0.0
    last_res = {}
    max_attempts = CFG["IOC_MAX_ATTEMPTS"]
    retry_delay_s = CFG["IOC_RETRY_DELAY_S"]

    for attempt in range(1, max_attempts + 1):
        if remaining <= 0:
            break
        v2_side = "bid" if outcome_side == "yes" else "ask"
        raw_yes_price = ask_price if outcome_side == "yes" else (1.0 - ask_price)
        snapped_price = snap_price(raw_yes_price, 0.01, min_price=0.01, max_price=0.99)
        attempt_client_order_id = f"smart-{uuid.uuid4().hex[:16]}"
        payload = {
            "ticker": ticker,
            "side": v2_side,
            "count": f"{remaining:.2f}",
            "price": snapped_price,
            "time_in_force": "immediate_or_cancel",
            "self_trade_prevention_type": "taker_at_cross",
            "client_order_id": attempt_client_order_id,
            "cancel_order_on_pause": True,
        }
        append_log({
            "event": "order_attempt",
            "dry_run": CFG["DRY_RUN"],
            "ticker": ticker,
            "side": outcome_side,
            "price": ask_price,
            "count": remaining,
            "attempt": attempt,
            "client_order_id": attempt_client_order_id,
        })
        if CFG["DRY_RUN"]:
            return {"dry_run": True, "payload": payload}, remaining

        path = "/trade-api/v2/portfolio/events/orders"
        try:
            res = await client.post(
                f"{BASE_URL}{path}",
                headers=kalshi_headers("POST", path),
                json=payload,
                timeout=4.0,
            )
            if res.status_code == 429 or res.status_code >= 500:
                wait_s = _retry_after_seconds(res, retry_delay_s, 0.1, 2.0)
                append_log({
                    "event": "order_retryable_status",
                    "ticker": ticker,
                    "attempt": attempt,
                    "status_code": res.status_code,
                    "wait_s": wait_s,
                })
                if attempt < max_attempts:
                    await asyncio.sleep(wait_s)
                    continue
                if total_filled > 0:
                    break
                res.raise_for_status()
            if 400 <= res.status_code < 500:
                body_text = res.text[:500]
                STATE["order_400_cooldowns"][(ticker, outcome_side)] = (
                    time.monotonic() + CFG["ORDER_400_COOLDOWN_S"]
                )
                logger.warning(
                    "ORDER_4XX status=%s payload=%s body=%s",
                    res.status_code, payload, body_text,
                )
                append_log({
                    "event": "order_4xx_body",
                    "ticker": ticker,
                    "attempt": attempt,
                    "status_code": res.status_code,
                    "payload": payload,
                    "body": body_text,
                })
                if total_filled > 0:
                    break
                res.raise_for_status()
            last_res = res.json()
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code if exc.response is not None else 0
            append_log({
                "event": "order_http_error",
                "ticker": ticker,
                "attempt": attempt,
                "status_code": status_code,
                "filled_so_far": total_filled,
            })
            if 400 <= status_code < 500:
                if total_filled > 0:
                    break
                raise
            if status_code == 429 or status_code >= 500:
                wait_s = _retry_after_seconds(exc.response, retry_delay_s, 0.1, 2.0)
                if attempt < max_attempts:
                    await asyncio.sleep(wait_s)
                    continue
            if total_filled > 0:
                break
            raise
        except Exception as exc:
            append_log({
                "event": "order_error",
                "ticker": ticker,
                "attempt": attempt,
                "error": f"{type(exc).__name__}: {exc}",
                "filled_so_far": total_filled,
            })
            if total_filled > 0:
                break
            raise

        filled = float(last_res.get("fill_count_fp") or last_res.get("fill_count") or 0.0)
        total_filled = round(total_filled + filled, 2)
        remaining = round(max(0.0, target_count - total_filled), 2)

        append_log({
            "event": "order_result",
            "ticker": ticker,
            "attempt": attempt,
            "client_order_id": attempt_client_order_id,
            "order_id": last_res.get("order_id"),
            "fill_count": filled,
            "remaining_count": remaining,
            "average_fill_price": last_res.get("average_fill_price"),
        })

        if remaining <= 0:
            break
        await asyncio.sleep(retry_delay_s)

    return last_res, total_filled

async def place_take_profit_sell(
    client: httpx.AsyncClient,
    ticker: str,
    outcome_side: str,
    count_str: str,
    tp_price: float,
    held_qty: float,
) -> dict:
    requested_qty = float(count_str)
    clamped_qty = math.floor(min(max(0.0, requested_qty), max(0.0, held_qty)) * 100) / 100.0
    if clamped_qty <= 0:
        return {"skipped": True, "reason": "no_held_qty", "count": 0.0}

    v2_side = "ask" if outcome_side == "yes" else "bid"
    yes_tp = tp_price if outcome_side == "yes" else (1.0 - tp_price)
    payload = {
        "ticker": ticker,
        "side": v2_side,
        "count": f"{clamped_qty:.2f}",
        "price": snap_price(yes_tp, 0.01, min_price=0.01, max_price=0.99),
        "time_in_force": "good_till_canceled",
        "self_trade_prevention_type": "maker",
        "client_order_id": f"tp-{uuid.uuid4().hex[:16]}",
        "cancel_order_on_pause": True,
    }
    if CFG["DRY_RUN"]:
        return {"dry_run": True, "count": clamped_qty, "payload": payload}

    path = "/trade-api/v2/portfolio/events/orders"
    last_exc: Optional[Exception] = None
    for attempt in range(1, 4):
        try:
            res = await client.post(
                f"{BASE_URL}{path}",
                headers=kalshi_headers("POST", path),
                json=payload,
                timeout=4.0,
            )
            if res.status_code == 429 or res.status_code >= 500:
                if attempt < 3:
                    await asyncio.sleep(_retry_after_seconds(res, 0.5, 0.25, 2.0))
                    continue
            if 400 <= res.status_code < 500:
                logger.warning(
                    "TP_4XX status=%s payload=%s body=%s",
                    res.status_code, payload, res.text[:500],
                )
            res.raise_for_status()
            out = res.json()
            out["_exit_count"] = clamped_qty
            return out
        except Exception as exc:
            last_exc = exc
            if attempt < 3:
                await asyncio.sleep(0.5)
                continue
            raise last_exc
    return {}

# ---------------------------------------------------------------------------
# Decision Engine
# ---------------------------------------------------------------------------
def evaluate_entry(market: dict, ob: dict, cb: float, kr: float, balance: Optional[float]):
    ticker = market["ticker"]
    secs = market["_secs_left"]
    strike = float(market.get("floor_strike") or 0.0)
    mid_spot = 0.5 * (cb + kr)
    div = abs(cb - kr)
    sigma = estimate_sigma_per_sqrt_s()
    vel = estimate_spot_velocity(10.0)

    _roll_pnl_day_if_needed()

    STATE["last_signal"] = {
        "ticker": ticker,
        "secs_left": round(secs, 1),
        "mid_spot": round(mid_spot, 2),
        "strike": strike,
        "yes_ask": ob["best_yes_ask"],
        "no_ask": ob["best_no_ask"],
        "yes_ask_sz": ob["yes_ask_sz"],
        "no_ask_sz": ob["no_ask_sz"],
        "vel_usd_s": round(vel, 2),
        "spot_div": round(div, 2),
        "sigma": round(sigma, 6),
    }

    if STATE["killed"] or not STATE["armed"]:
        return None, record_skip(
            ticker, secs, "killed_or_disarmed",
            armed=STATE["armed"], killed=STATE["killed"],
        )
    if ticker in STATE["entered_tickers"]:
        return None, record_skip(ticker, secs, "already_entered_ticker")

    # Bot-only realized P&L guard (unaffected by manual trades / locked cash)
    bot_loss = -STATE["bot_realized_pnl_today"]
    if bot_loss >= CFG["MAX_DAILY_LOSS_DOLLARS"]:
        STATE["armed"] = False
        logger.warning(
            "DAILY_LOSS_TRIP bot_realized_loss=%.4f limit=%.4f",
            bot_loss, CFG["MAX_DAILY_LOSS_DOLLARS"],
        )
        return None, record_skip(
            ticker, secs, "daily_loss_limit_tripped",
            bot_realized_loss=round(bot_loss, 4), limit=CFG["MAX_DAILY_LOSS_DOLLARS"],
        )

    if not (CFG["ENTRY_MIN_SECS"] <= secs <= CFG["ENTRY_MAX_SECS"]):
        return None, record_skip(
            ticker, secs, f"outside_window_{secs:.0f}s",
            min_s=CFG["ENTRY_MIN_SECS"], max_s=CFG["ENTRY_MAX_SECS"],
        )
    if div > CFG["MAX_SPOT_DIVERGENCE_USD"]:
        return None, record_skip(
            ticker, secs, f"spot_div_{div:.1f}",
            div=round(div, 2), max_div=CFG["MAX_SPOT_DIVERGENCE_USD"],
        )
    if sigma > CFG["MAX_SIGMA_PER_SQRT_S"]:
        return None, record_skip(
            ticker, secs, f"high_vol_regime_{sigma:.6f}",
            sigma=round(sigma, 6), max_sigma=CFG["MAX_SIGMA_PER_SQRT_S"],
        )

    side = None
    ask = 0.0
    cushion = 0.0
    count = 0.0
    fail_reasons = []

    if mid_spot > strike:
        cushion = min(cb - strike, kr - strike)
        ask = ob["best_yes_ask"]
        if cushion < CFG["MIN_CUSHION_USD"]:
            fail_reasons.append(f"cushion_yes:{cushion:.2f}<{CFG['MIN_CUSHION_USD']}")
        if ob["yes_ask_sz"] < CFG["MIN_TOP_DEPTH"]:
            fail_reasons.append(f"depth_yes:{ob['yes_ask_sz']}<{CFG['MIN_TOP_DEPTH']}")
        if vel < CFG["MAX_ADVERSE_VEL_USD_PER_S"]:
            fail_reasons.append(f"vel_yes:{vel:.2f}<{CFG['MAX_ADVERSE_VEL_USD_PER_S']}")
        if not (CFG["ENTRY_MIN_DOLLARS"] <= ask <= CFG["ENTRY_MAX_DOLLARS"]):
            fail_reasons.append(f"ask_yes:{ask:.4f} not in [{CFG['ENTRY_MIN_DOLLARS']},{CFG['ENTRY_MAX_DOLLARS']}]")
        if STATE["order_400_cooldowns"].get((ticker, "yes"), 0.0) > time.monotonic():
            fail_reasons.append("order_400_cooldown_yes")
        if not fail_reasons:
            count = math.floor((CFG["MAX_COST_DOLLARS"] / ask) * 100) / 100.0
            if count >= 0.01:
                side = "yes"
            else:
                fail_reasons.append("count_lt_0.01")
    elif mid_spot < strike:
        cushion = min(strike - cb, strike - kr)
        ask = ob["best_no_ask"]
        if cushion < CFG["MIN_CUSHION_USD"]:
            fail_reasons.append(f"cushion_no:{cushion:.2f}<{CFG['MIN_CUSHION_USD']}")
        if ob["no_ask_sz"] < CFG["MIN_TOP_DEPTH"]:
            fail_reasons.append(f"depth_no:{ob['no_ask_sz']}<{CFG['MIN_TOP_DEPTH']}")
        if (-vel) < CFG["MAX_ADVERSE_VEL_USD_PER_S"]:
            fail_reasons.append(f"vel_no:{(-vel):.2f}<{CFG['MAX_ADVERSE_VEL_USD_PER_S']}")
        if not (CFG["ENTRY_MIN_DOLLARS"] <= ask <= CFG["ENTRY_MAX_DOLLARS"]):
            fail_reasons.append(f"ask_no:{ask:.4f} not in [{CFG['ENTRY_MIN_DOLLARS']},{CFG['ENTRY_MAX_DOLLARS']}]")
        if STATE["order_400_cooldowns"].get((ticker, "no"), 0.0) > time.monotonic():
            fail_reasons.append("order_400_cooldown_no")
        if not fail_reasons:
            count = math.floor((CFG["MAX_COST_DOLLARS"] / ask) * 100) / 100.0
            if count >= 0.01:
                side = "no"
            else:
                fail_reasons.append("count_lt_0.01")
    else:
        fail_reasons.append("spot_eq_strike")

    if side is None:
        return None, record_skip(
            ticker, secs, "no_valid_setup",
            mid_spot=round(mid_spot, 2),
            strike=strike,
            cushion=round(cushion, 2),
            vel=round(vel, 2),
            yes_ask=ob["best_yes_ask"],
            no_ask=ob["best_no_ask"],
            checks=fail_reasons,
        )

    return {
        "ticker": ticker,
        "side": side,
        "ask": ask,
        "target_count": count,
        "spot_at_entry": round(mid_spot, 2),
        "strike": strike,
        "secs_left": round(secs, 1),
        "cushion": round(cushion, 2),
        "spot_div": round(div, 2),
        "vel_usd_s": round(vel, 2),
        "sigma": round(sigma, 6),
    }, "ok"

# ---------------------------------------------------------------------------
# Background Loops: Entry Engine + Settlement Grader
# ---------------------------------------------------------------------------
async def settlement_loop():
    async with httpx.AsyncClient() as client:
        while True:
            now = time.time()
            if now < STATE["settlement_backoff_until"]:
                await asyncio.sleep(min(10.0, STATE["settlement_backoff_until"] - now))
                continue
            for ticker, side in list(STATE["pending_settlements"].items()):
                path = f"/trade-api/v2/markets/{ticker}"
                try:
                    res = await client.get(f"{READ_URL}{path}", headers=read_headers(path), timeout=4.0)
                    if res.status_code == 429:
                        STATE["settlement_429_count"] += 1
                        wait_s = _retry_after_seconds(res, 5.0, 2.0, 30.0)
                        STATE["settlement_backoff_until"] = time.time() + wait_s
                        log_throttled("settlement_err", f"{ticker} 429 backoff {wait_s:.0f}s", 60.0)
                        break
                    res.raise_for_status()
                    m = res.json().get("market", {})
                    result = (m.get("result") or "").lower()
                    if result in ("yes", "no"):
                        outcome = "win" if result == side else "loss"
                        meta = STATE["entry_meta"].get(ticker, {})
                        ask = float(meta.get("ask") or 0.0)
                        qty = float(meta.get("filled_count") or 0.0)
                        realized_pnl = round(
                            ((1.0 - ask) * qty) if outcome == "win" else (-ask * qty), 4
                        )
                        _roll_pnl_day_if_needed()
                        STATE["bot_realized_pnl_today"] = round(
                            STATE["bot_realized_pnl_today"] + realized_pnl, 4
                        )
                        append_log({
                            "event": "settlement",
                            "ticker": ticker,
                            "picked_side": side,
                            "result": result,
                            "outcome": outcome,
                            "realized_pnl": realized_pnl,
                        })
                        STATE["balance_dirty"] = True
                        logger.info(
                            "SETTLED ticker=%s side=%s result=%s outcome=%s pnl=%.4f",
                            ticker, side, result, outcome, realized_pnl,
                        )
                        STATE["pending_settlements"].pop(ticker, None)
                        STATE["bot_positions"].pop(ticker, None)
                except httpx.HTTPStatusError as e:
                    if e.response is not None and e.response.status_code == 429:
                        STATE["settlement_429_count"] += 1
                        wait_s = _retry_after_seconds(e.response, 5.0, 2.0, 30.0)
                        STATE["settlement_backoff_until"] = time.time() + wait_s
                        log_throttled("settlement_err", f"{ticker} 429 backoff {wait_s:.0f}s", 60.0)
                        break
                    log_throttled("settlement_err", f"{ticker} {type(e).__name__}: {e}", 60.0)
                except Exception as e:
                    log_throttled("settlement_err", f"{ticker} {type(e).__name__}: {e}", 60.0)
            await asyncio.sleep(20.0)

async def bot_loop():
    logger.info("BOT_LOOP_START env=%s dry_run=%s series=%s", ENV, CFG["DRY_RUN"], CFG["SERIES_TICKER"])
    async with httpx.AsyncClient() as client:
        while True:
            t0 = time.time()
            try:
                cb, kr = await fetch_spot(client)
                STATE["spot_history"].append((t0, 0.5 * (cb + kr)))
                market = await fetch_active_market(client)
                if market:
                    ob = await fetch_orderbook(client, market["ticker"])
                    if ob is None:
                        STATE["last_decision"] = record_skip(
                            market["ticker"], market.get("_secs_left"), "orderbook_throttled_stale_or_missing"
                        )
                        elapsed = time.time() - t0
                        await asyncio.sleep(max(0.1, CFG["POLL_SECONDS"] - elapsed))
                        continue
                    bal = await fetch_balance_dollars(client)
                    signal, reason = evaluate_entry(market, ob, cb, kr, bal)
                    STATE["last_decision"] = reason
                    if signal:
                        _, total_filled = await place_entry_with_retries(
                            client,
                            signal["ticker"],
                            signal["side"],
                            signal["ask"],
                            signal["target_count"],
                        )
                        if total_filled > 0:
                            STATE["entered_tickers"].add(signal["ticker"])
                            STATE["entry_meta"][signal["ticker"]] = {
                                "ask": signal["ask"],
                                "filled_count": total_filled,
                            }
                            STATE["bot_positions"][signal["ticker"]] = round(
                                STATE["bot_positions"].get(signal["ticker"], 0.0) + total_filled, 2
                            )
                            STATE["pending_settlements"][signal["ticker"]] = signal["side"]
                            STATE["trades_today"] += 1
                            STATE["balance_dirty"] = True
                            append_log({
                                "event": "entry",
                                "dry_run": CFG["DRY_RUN"],
                                "filled_count": total_filled,
                                "tp_price": CFG["TAKE_PROFIT_PRICE"],
                                **signal,
                            })
                            logger.info(
                                "ENTRY ticker=%s side=%s ask=%.4f filled=%.2f",
                                signal["ticker"], signal["side"], signal["ask"], total_filled,
                            )

                            tp_order_id = None
                            held_qty = STATE["bot_positions"].get(signal["ticker"], 0.0)
                            try:
                                tp_res = await place_take_profit_sell(
                                    client,
                                    signal["ticker"],
                                    signal["side"],
                                    f"{total_filled:.2f}",
                                    CFG["TAKE_PROFIT_PRICE"],
                                    held_qty,
                                )
                                if (tp_res or {}).get("skipped"):
                                    logger.info("TP_SKIP ticker=%s reason=%s", signal["ticker"], tp_res.get("reason"))
                                else:
                                    tp_order_id = (tp_res or {}).get("order_id")
                                    used_qty = float((tp_res or {}).get("_exit_count") or (tp_res or {}).get("count") or 0.0)
                                    if used_qty > 0:
                                        STATE["bot_positions"][signal["ticker"]] = round(
                                            max(0.0, STATE["bot_positions"][signal["ticker"]] - used_qty), 2
                                        )
                                    if tp_order_id:
                                        STATE["tp_orders"][signal["ticker"]] = tp_order_id
                                    append_log({
                                        "event": "take_profit_placed",
                                        "dry_run": CFG["DRY_RUN"],
                                        "ticker": signal["ticker"],
                                        "side": signal["side"],
                                        "count": used_qty,
                                        "tp_price": CFG["TAKE_PROFIT_PRICE"],
                                        "tp_order_id": tp_order_id,
                                    })
                                    logger.info(
                                        "TP ticker=%s side=%s px=%.4f qty=%.2f id=%s",
                                        signal["ticker"], signal["side"], CFG["TAKE_PROFIT_PRICE"], used_qty, tp_order_id,
                                    )
                            except Exception as tp_exc:
                                append_log({
                                    "event": "take_profit_failed",
                                    "dry_run": CFG["DRY_RUN"],
                                    "ticker": signal["ticker"],
                                    "side": signal["side"],
                                    "count": held_qty,
                                    "tp_price": CFG["TAKE_PROFIT_PRICE"],
                                    "error": f"{type(tp_exc).__name__}: {tp_exc}",
                                })
                                logger.warning(
                                    "TP_ERR ticker=%s %s: %s",
                                    signal["ticker"], type(tp_exc).__name__, tp_exc,
                                )

                            STATE["last_decision"] = f"filled_{signal['side']}_{total_filled:.2f}@{signal['ask']:.2f}"
                        else:
                            reason = record_skip(
                                signal["ticker"], signal["secs_left"],
                                f"missed_ioc_{signal['side']}@{signal['ask']:.2f}",
                                side=signal["side"], ask=signal["ask"],
                            )
                            STATE["last_decision"] = reason
                else:
                    STATE["last_decision"] = record_skip(None, None, "no_open_market")
                STATE["consecutive_errors"] = 0
            except Exception as e:
                STATE["consecutive_errors"] += 1
                err_reason = f"error: {type(e).__name__}: {e}"
                STATE["last_decision"] = record_skip(None, None, err_reason)
                log_throttled("error", err_reason, 30.0)
            elapsed = time.time() - t0
            await asyncio.sleep(max(0.1, CFG["POLL_SECONDS"] - elapsed))

@asynccontextmanager
async def lifespan(app: FastAPI):
    hydrate_state_from_log()
    t1 = asyncio.create_task(bot_loop())
    t2 = asyncio.create_task(settlement_loop())
    yield
    t1.cancel()
    t2.cancel()

app = FastAPI(lifespan=lifespan)

def check_auth(token: str = ""):
    if CONTROL_TOKEN and token != CONTROL_TOKEN:
        raise HTTPException(status_code=401, detail="unauthorized")

@app.get("/status")
def status(token: str = ""):
    check_auth(token)
    _roll_pnl_day_if_needed()
    cached_m = STATE["cached_market"] or {}
    ob_age = (time.time() - STATE["last_orderbook_at"]) if STATE["last_orderbook_at"] else None
    return {
        "armed": STATE["armed"],
        "killed": STATE["killed"],
        "dry_run": CFG["DRY_RUN"],
        "env": ENV,
        "signed_reads": SIGNED_READS,
        "config_summary": {
            "max_cost_dollars": CFG["MAX_COST_DOLLARS"],
            "entry_min_dollars": CFG["ENTRY_MIN_DOLLARS"],
            "entry_max_dollars": CFG["ENTRY_MAX_DOLLARS"],
            "take_profit_price": CFG["TAKE_PROFIT_PRICE"],
            "balance_poll_interval_s": CFG["BALANCE_POLL_INTERVAL_S"],
            "max_daily_loss_dollars": CFG["MAX_DAILY_LOSS_DOLLARS"],
        },
        "trades_today": STATE["trades_today"],
        "bot_realized_pnl_today": STATE["bot_realized_pnl_today"],
        "pending_settlements": len(STATE["pending_settlements"]),
        "tp_orders_active": len(STATE["tp_orders"]),
        "consecutive_errors": STATE["consecutive_errors"],
        "market_429_count": STATE["market_429_count"],
        "orderbook_429_count": STATE["orderbook_429_count"],
        "settlement_429_count": STATE["settlement_429_count"],
        "market_from_cache": STATE["market_from_cache"],
        "cached_ticker": cached_m.get("ticker"),
        "orderbook_age_s": round(ob_age, 2) if ob_age is not None else None,
        "orderbook_backoff_remaining_s": round(max(0.0, STATE["orderbook_backoff_until"] - time.time()), 1),
        "balance_backoff_remaining_s": round(max(0.0, STATE["balance_backoff_until"] - time.time()), 1),
        "settlement_backoff_remaining_s": round(max(0.0, STATE["settlement_backoff_until"] - time.time()), 1),
        "last_decision": STATE["last_decision"],
        "last_signal": STATE["last_signal"],
        "last_skip": STATE["last_skip"],
        "entered_tickers": list(STATE["entered_tickers"])[-10:],
    }

@app.get("/last-skip")
def last_skip(token: str = ""):
    check_auth(token)
    return {
        "last_skip": STATE["last_skip"],
        "recent_skips": list(STATE["recent_skips"])[-15:][::-1],
    }

@app.get("/stats")
def stats(token: str = ""):
    check_auth(token)
    return read_stats()

@app.post("/arm")
def arm(token: str = ""):
    check_auth(token)
    STATE["killed"] = False
    STATE["armed"] = True
    logger.info("STATE armed=True")
    return {"armed": True, "killed": False}

@app.post("/disarm")
def disarm(token: str = ""):
    check_auth(token)
    STATE["armed"] = False
    logger.info("STATE armed=False")
    return {"armed": False}

@app.post("/kill")
def kill(token: str = ""):
    check_auth(token)
    STATE["armed"] = False
    STATE["killed"] = True
    logger.warning("STATE killed=True")
    return {"armed": False, "killed": True}
