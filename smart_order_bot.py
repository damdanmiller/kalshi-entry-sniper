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
from datetime import datetime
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

API_KEY_ID = os.getenv("KALSHI_API_KEY_ID", "").strip()
PRIVATE_KEY_PEM = os.getenv("KALSHI_PRIVATE_KEY_PEM", "").replace("\\n", "\n").strip()
CONTROL_TOKEN = os.getenv("CONTROL_TOKEN", "").strip()
LOG_PATH = os.getenv("TRADE_LOG_PATH", "trade_log.jsonl").strip()

CFG = {
    "AUTO_ARM": _env_bool("AUTO_ARM", False),
    "DRY_RUN": _env_bool("DRY_RUN", True),
    "SERIES_TICKER": os.getenv("SERIES_TICKER", "KXBTC15M").strip(),
    "POLL_SECONDS": _env_float("POLL_SECONDS", 1.0),
    # Budget & narrow entry bounds
    "MAX_COST_DOLLARS": _env_float("MAX_COST_DOLLARS", 0.30),
    "ENTRY_MIN_DOLLARS": _env_float("ENTRY_MIN_DOLLARS", 0.97),
    "ENTRY_MAX_DOLLARS": _env_float("ENTRY_MAX_DOLLARS", 0.99),
    "ENTRY_MIN_SECS": _env_float("ENTRY_MIN_SECS", 1.0),
    "ENTRY_MAX_SECS": _env_float("ENTRY_MAX_SECS", 240.0),
    # Retries & automated take-profit exit
    "IOC_MAX_ATTEMPTS": _env_int("IOC_MAX_ATTEMPTS", 4),
    "IOC_RETRY_DELAY_S": _env_float("IOC_RETRY_DELAY_S", 0.25),
    "TAKE_PROFIT_PRICE": _env_float("TAKE_PROFIT_PRICE", 0.997),
    # Trap / chaos filters
    "MIN_CUSHION_USD": _env_float("MIN_CUSHION_USD", 50.0),
    "MAX_SPOT_DIVERGENCE_USD": _env_float("MAX_SPOT_DIVERGENCE_USD", 35.0),
    "MIN_TOP_DEPTH": _env_float("MIN_TOP_DEPTH", 5.0),
    "MAX_ADVERSE_VEL_USD_PER_S": _env_float("MAX_ADVERSE_VEL_USD_PER_S", -3.0),
    "MAX_SIGMA_PER_SQRT_S": _env_float("MAX_SIGMA_PER_SQRT_S", 0.00035),
    # Account-level safety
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

def snap_price(price: float, step: float = 0.01) -> str:
    snapped = round(round(price / step) * step, 4)
    return f"{max(0.0001, min(0.9999, snapped)):.4f}"

# ---------------------------------------------------------------------------
# JSONL Trade & Outcome Logger
# ---------------------------------------------------------------------------
def append_log(record: dict):
    record["logged_at"] = datetime.utcnow().isoformat() + "Z"
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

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
    "pending_settlements": {},
    "tp_orders": {},
    "trades_today": 0,
    "start_balance_dollars": None,
    "last_balance_dollars": None,
    "balance_backoff_until": 0.0,
    "last_429_log_at": 0.0,
    "last_error_log_at": 0.0,
    "last_decision": "booted",
    "last_signal": {},
    "last_skip": None,
    "recent_skips": deque(maxlen=50),
    "consecutive_errors": 0,
    "spot_history": deque(maxlen=120),
}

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
        "recorded_at": datetime.utcnow().isoformat() + "Z",
    }
    STATE["last_skip"] = entry
    STATE["recent_skips"].append(entry)
    return reason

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

async def fetch_active_market(client: httpx.AsyncClient) -> Optional[dict]:
    path = "/trade-api/v2/markets"
    res = await client.get(
        f"{READ_URL}{path}",
        params={"series_ticker": CFG["SERIES_TICKER"], "status": "open"},
        timeout=4.0,
    )
    res.raise_for_status()
    markets = res.json().get("markets", [])
    now = time.time()
    best = None
    best_secs = float("inf")
    for m in markets:
        close_ts = m.get("close_time")
        if not close_ts:
            continue
        dt = datetime.fromisoformat(close_ts.replace("Z", "+00:00")).timestamp()
        secs = dt - now
        if 1 < secs < best_secs:
            best_secs = secs
            m["_secs_left"] = secs
            best = m
    return best

async def fetch_orderbook(client: httpx.AsyncClient, ticker: str) -> dict:
    path = f"/trade-api/v2/markets/{ticker}/orderbook"
    res = await client.get(f"{READ_URL}{path}", timeout=3.0)
    res.raise_for_status()
    ob = res.json().get("orderbook_fp", {})
    yes_bids = ob.get("yes_dollars", [])
    no_bids = ob.get("no_dollars", [])
    best_yes_bid = float(yes_bids[-1][0]) if yes_bids else 0.0
    best_yes_bid_sz = float(yes_bids[-1][1]) if yes_bids else 0.0
    best_no_bid = float(no_bids[-1][0]) if no_bids else 0.0
    best_no_bid_sz = float(no_bids[-1][1]) if no_bids else 0.0
    return {
        "best_yes_ask": round(1.0 - best_no_bid, 4) if best_no_bid > 0 else 1.0,
        "best_no_ask": round(1.0 - best_yes_bid, 4) if best_yes_bid > 0 else 1.0,
        "yes_ask_sz": best_no_bid_sz,
        "no_ask_sz": best_yes_bid_sz,
    }

async def fetch_balance_dollars(client: httpx.AsyncClient) -> Optional[float]:
    if not API_KEY_ID or PRIVATE_KEY is None:
        return None
    now = time.time()
    if now < STATE["balance_backoff_until"]:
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
        return bal
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 429:
            retry_after = e.response.headers.get("Retry-After")
            wait_s = float(retry_after) if retry_after else 15.0
            STATE["balance_backoff_until"] = time.time() + max(5.0, min(wait_s, 60.0))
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
    client_order_id = f"smart-{uuid.uuid4().hex[:16]}"

    for attempt in range(1, max_attempts + 1):
        if remaining <= 0:
            break
        v2_side = "bid" if outcome_side == "yes" else "ask"
        yes_price = ask_price if outcome_side == "yes" else (1.0 - ask_price)
        payload = {
            "ticker": ticker,
            "side": v2_side,
            "count": f"{remaining:.2f}",
            "price": snap_price(yes_price, 0.01),
            "time_in_force": "immediate_or_cancel",
            "self_trade_prevention_type": "taker_at_cross",
            "client_order_id": client_order_id,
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
            "client_order_id": client_order_id,
        })
        if CFG["DRY_RUN"]:
            return {"dry_run": True, "payload": payload}, remaining

        path = "/trade-api/v2/portfolio/events/orders"
        res = await client.post(
            f"{BASE_URL}{path}",
            headers=kalshi_headers("POST", path),
            json=payload,
            timeout=4.0,
        )
        res.raise_for_status()
        last_res = res.json()

        filled = float(last_res.get("fill_count_fp") or last_res.get("fill_count") or 0.0)
        total_filled = round(total_filled + filled, 2)
        remaining = round(max(0.0, target_count - total_filled), 2)

        append_log({
            "event": "order_result",
            "ticker": ticker,
            "attempt": attempt,
            "client_order_id": client_order_id,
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
) -> dict:
    v2_side = "ask" if outcome_side == "yes" else "bid"
    yes_tp = tp_price if outcome_side == "yes" else (1.0 - tp_price)
    payload = {
        "ticker": ticker,
        "side": v2_side,
        "count": count_str,
        "price": f"{max(0.0001, min(0.9999, yes_tp)):.4f}",
        "time_in_force": "good_till_canceled",
        "self_trade_prevention_type": "maker",
        "client_order_id": f"tp-{uuid.uuid4().hex[:16]}",
        "cancel_order_on_pause": True,
    }
    if CFG["DRY_RUN"]:
        return {"dry_run": True, "payload": payload}

    path = "/trade-api/v2/portfolio/events/orders"
    res = await client.post(
        f"{BASE_URL}{path}",
        headers=kalshi_headers("POST", path),
        json=payload,
        timeout=4.0,
    )
    res.raise_for_status()
    return res.json()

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
    if balance is not None:
        if STATE["start_balance_dollars"] is None:
            STATE["start_balance_dollars"] = balance
        drawdown = STATE["start_balance_dollars"] - balance
        if drawdown >= CFG["MAX_DAILY_LOSS_DOLLARS"]:
            STATE["armed"] = False
            logger.warning("DAILY_LOSS_TRIP drawdown=%.4f limit=%.4f", drawdown, CFG["MAX_DAILY_LOSS_DOLLARS"])
            return None, record_skip(
                ticker, secs, "daily_loss_limit_tripped",
                drawdown=round(drawdown, 4), limit=CFG["MAX_DAILY_LOSS_DOLLARS"],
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
            for ticker, side in list(STATE["pending_settlements"].items()):
                try:
                    res = await client.get(f"{READ_URL}/trade-api/v2/markets/{ticker}", timeout=4.0)
                    res.raise_for_status()
                    m = res.json().get("market", {})
                    result = (m.get("result") or "").lower()
                    if result in ("yes", "no"):
                        outcome = "win" if result == side else "loss"
                        append_log({
                            "event": "settlement",
                            "ticker": ticker,
                            "picked_side": side,
                            "result": result,
                            "outcome": outcome,
                        })
                        logger.info("SETTLED ticker=%s side=%s result=%s outcome=%s", ticker, side, result, outcome)
                        STATE["pending_settlements"].pop(ticker, None)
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
                            tp_res = await place_take_profit_sell(
                                client,
                                signal["ticker"],
                                signal["side"],
                                f"{total_filled:.2f}",
                                CFG["TAKE_PROFIT_PRICE"],
                            )
                            tp_order_id = (tp_res or {}).get("order_id")
                            STATE["entered_tickers"].add(signal["ticker"])
                            STATE["pending_settlements"][signal["ticker"]] = signal["side"]
                            if tp_order_id:
                                STATE["tp_orders"][signal["ticker"]] = tp_order_id
                            STATE["trades_today"] += 1
                            append_log({
                                "event": "take_profit_placed",
                                "dry_run": CFG["DRY_RUN"],
                                "ticker": signal["ticker"],
                                "side": signal["side"],
                                "count": total_filled,
                                "tp_price": CFG["TAKE_PROFIT_PRICE"],
                                "tp_order_id": tp_order_id,
                            })
                            append_log({
                                "event": "entry",
                                "dry_run": CFG["DRY_RUN"],
                                "filled_count": total_filled,
                                "tp_price": CFG["TAKE_PROFIT_PRICE"],
                                "tp_order_id": tp_order_id,
                                **signal,
                            })
                            logger.info(
                                "ENTRY ticker=%s side=%s ask=%.4f filled=%.2f",
                                signal["ticker"], signal["side"], signal["ask"], total_filled,
                            )
                            logger.info(
                                "TP ticker=%s side=%s px=%.4f qty=%.2f id=%s",
                                signal["ticker"], signal["side"], CFG["TAKE_PROFIT_PRICE"], total_filled, tp_order_id,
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
    return {
        "armed": STATE["armed"],
        "killed": STATE["killed"],
        "dry_run": CFG["DRY_RUN"],
        "env": ENV,
        "trades_today": STATE["trades_today"],
        "pending_settlements": len(STATE["pending_settlements"]),
        "tp_orders_active": len(STATE["tp_orders"]),
        "consecutive_errors": STATE["consecutive_errors"],
        "balance_backoff_remaining_s": round(max(0.0, STATE["balance_backoff_until"] - time.time()), 1),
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
