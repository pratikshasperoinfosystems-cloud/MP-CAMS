# ============================================================
# Central Alert Management System (CAMS) — FastAPI Application
# Production-ready with real-time WebSocket syncing
# ============================================================
import re
import httpx
import uuid
import os
import time
import json
import hashlib
import asyncio
import logging
import calendar
import io
from contextlib import asynccontextmanager
from datetime import datetime, date, timedelta, timezone
from typing import List, Optional, Dict, Union
from decimal import Decimal
from fastapi.responses import HTMLResponse
import pytz
import pandas as pd
from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect, Query, HTTPException,
    Depends, APIRouter,Request
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from jose import jwt, JWTError
from redis import asyncio as redis
from databases import Database
from openpyxl.styles import Font, PatternFill, Alignment
from dotenv import load_dotenv

from database import database
from database2 import database2
import firebase_admin
from firebase_admin import credentials, messaging

# ============================================================
# Environment Configuration
# ============================================================
load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is missing in environment variables.")

ALGORITHM = "HS256"

ALLOWED_ORIGINS = os.getenv(
    "ALLOWED_ORIGINS",
    "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000,https://cams.jaesmp.com,http://cams.jaesmp.com"
).split(",")


# ============================================================
# Logging Configuration (Production Ready)
# ============================================================
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("central_alerts")


# ============================================================
# Timezone
# ============================================================
ist = pytz.timezone("Asia/Kolkata")
now = datetime.now(ist)
formatted_time = now.strftime("%Y-%m-%d %H:%M:%S")
logger.info(f"Server time: {formatted_time}")


# ============================================================
# Constants
# ============================================================
MAX_CACHE_ENTRIES = 2000
WS_QUEUE_MAX_SIZE = 1000


# ============================================================
# Global State
# ============================================================
_cache = {}
_cache_expiry = {}
_payload_cache = {}
_payload_locks = {}
redis_client = None
connected_clients: dict[str, List[WebSocket]] = {}

alert_worker_task = None
notifier_task = None
redis_sub_task = None
denial_worker_task = None
esc_bump_task = None
fuel_level_task = None
fuel_drain_task = None
fuel_bump_task = None

FUEL_GPS_USERNAME = os.getenv("FUEL_GPS_USERNAME")
FUEL_GPS_PASSWORD = os.getenv("FUEL_GPS_PASSWORD")
_fuel_auth_token = None

security = HTTPBearer()


# ============================================================
# Redis Initialization & Pub/Sub
# ============================================================
async def init_redis():
    """Initialize Redis client (singleton)."""
    global redis_client
    if redis_client is None:
        redis_client = redis.from_url(
            "redis://localhost",
            encoding="utf-8",
            decode_responses=True,
            max_connections=100  
        )
    return redis_client


async def publish_to_redis(channel: str, payload: dict):
    """Publish a message to a Redis channel for cross-worker broadcast."""
    try:
        r = await init_redis()
        await r.publish(channel, json.dumps(payload, default=str))
    except Exception as e:
        logger.error(f"Redis publish failed on channel '{channel}': {e}")


async def redis_subscriber():
    logger.info("Redis Subscriber STARTED")

    while True:
        pubsub = None
        try:
            r = await init_redis()
            pubsub = r.pubsub()
            await pubsub.subscribe("central_alerts_channel")
            logger.info("Redis subscriber connected & subscribed to 'central_alerts_channel'")

            async for message in pubsub.listen():
                if message["type"] != "message":
                    continue

                try:
                    payload = json.loads(message["data"])
                except (json.JSONDecodeError, TypeError) as e:
                    logger.error(f"Redis subscriber: invalid JSON payload dropped: {e}")
                    continue

                dead = []
                for ws, info in manager.active_connections.items():
                    try:
                        info["queue"].put_nowait(payload)
                    except asyncio.QueueFull:
                        logger.warning(
                            f"Queue full, dropping client: {info.get('user_id', 'unknown')}"
                        )
                        dead.append(ws)

                for ws in dead:
                    try:
                        manager.disconnect(ws)
                    except Exception as disc_err:
                        logger.error(f"Disconnect failed for slow client: {disc_err}")

        except asyncio.CancelledError:
            logger.info("Redis subscriber cancelled — shutting down")
            if pubsub is not None:
                try:
                    await pubsub.close()
                except Exception:
                    pass
            raise

        except Exception as e:
            logger.exception(f"Redis subscriber error: {e} — reconnecting in 5s")
            if pubsub is not None:
                try:
                    await pubsub.close()   
                except Exception:
                    pass
            await asyncio.sleep(5)


# ============================================================
# Cached Query (Redis + Memory with eviction)
# ============================================================
async def cached_query(sql, params=None, ttl=15, fetch="all", db=database):
    await init_redis()

    key_data = {"db": id(db), "sql": sql, "params": params, "fetch": fetch}
    raw_key = json.dumps(key_data, sort_keys=True, default=str)
    cache_key = "cache_query:" + hashlib.md5(raw_key.encode()).hexdigest()

    now = time.time()

    if cache_key in _cache and now < _cache_expiry.get(cache_key, 0):
        return _cache[cache_key]

    try:
        redis_data = await redis_client.get(cache_key)
        if redis_data:
            result = json.loads(redis_data)
            _cache[cache_key] = result
            _cache_expiry[cache_key] = now + ttl
            return result
    except Exception as e:
        logger.warning(f"Redis cache read error, falling back to DB: {e}")

    if fetch == "one":
        row = await db.fetch_one(sql, params)
        result = dict(row) if row else None
    else:
        rows = await db.fetch_all(sql, params)
        result = [dict(r) for r in rows]

    _cache[cache_key] = result
    _cache_expiry[cache_key] = now + ttl

    if len(_cache) > MAX_CACHE_ENTRIES:
        sorted_keys = sorted(_cache_expiry.items(), key=lambda x: x[1])
        keys_to_remove = [k for k, _ in sorted_keys[:MAX_CACHE_ENTRIES // 4]]
        for k in keys_to_remove:
            _cache.pop(k, None)
            _cache_expiry.pop(k, None)
        logger.info(f"Cache evicted {len(keys_to_remove)} entries (remaining: {len(_cache)})")

    try:
        await redis_client.set(cache_key, json.dumps(result, default=str), ex=ttl)
    except Exception:
        pass

    return result


# ============================================================
# JWT Authentication
# ============================================================
def generate_token(user_id: str) -> str:
    payload = {
        "sub": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(hours=24)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(creds: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return payload["sub"]
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


async def verify_jwt_token(token: str):
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")

        row = await database.fetch_one(
            "SELECT clg_is_login FROM ems_colleague WHERE clg_ref_id = :u",
            {"u": user_id}
        )

        if not row or row["clg_is_login"] != "yes":
            return None

        return user_id
    except JWTError:
        return None


# ============================================================
# Helper Functions
# ============================================================
def format_seconds_to_mmss(total_seconds):
    minutes = int(total_seconds // 60)
    seconds = int(total_seconds % 60)
    return f"{minutes:02}:{seconds:02}"


def format_seconds_to_hhmmss(total_seconds):
    t = timedelta(seconds=int(total_seconds))
    return str(t)


def normalize_row(row):
    if not row:
        return {}
    try:
        data = dict(row._mapping)
    except AttributeError:
        data = row if isinstance(row, dict) else {}

    normalized = {}
    for k, v in data.items():
        if v is None:
            normalized[k] = None
        elif isinstance(v, (datetime, date)):
            normalized[k] = v.strftime("%Y-%m-%d %H:%M:%S")
        else:
            normalized[k] = str(v)
    return normalized


def serialize_row(row):
    if hasattr(row, '_mapping'):
        data = dict(row._mapping)
    elif hasattr(row, 'keys'):
        data = {key: row[key] for key in row.keys()}
    else:
        data = dict(row)

    for k, v in list(data.items()):
        if isinstance(v, (datetime, date)):
            data[k] = v.isoformat()
        elif isinstance(v, Decimal):
            data[k] = float(v)
    return data


def to_float(val):
    try:
        return float(val) if val not in ("", None) else None
    except Exception:
        return None


def to_datetime(val):
    try:
        if not val:
            return None
        if isinstance(val, datetime):
            return val
        return datetime.strptime(val, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def to_int(val):
    try:
        return int(val) if val not in ("", None) else None
    except Exception:
        return None


def hhmmss_to_seconds(value: str) -> int:
    try:
        if not value:
            return 0
        h, m, s = value.split(":")
        return int(h) * 3600 + int(m) * 60 + int(s)
    except Exception:
        return 0

def format_seconds_human(seconds):
    if seconds is None:
        return "N/A"

    seconds = int(seconds)

    if seconds < 60:
        return f"{seconds} sec"

    minutes = seconds // 60
    remaining_seconds = seconds % 60

    if minutes < 60:
        parts = [f"{minutes} min"]
        if remaining_seconds > 0:
            parts.append(f"{remaining_seconds} sec")
        return " ".join(parts)

    hours = minutes // 60
    remaining_minutes = minutes % 60

    parts = [f"{hours} hr"]
    if remaining_minutes > 0:
        parts.append(f"{remaining_minutes} min")
    return " ".join(parts)


def hash_filter(data: dict):
    return json.dumps(data, sort_keys=True)


def group_by_severity(rows):
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    grouped = {sev: [] for sev in severity_order}

    for r in rows:
        serialized = serialize_row(r)
        sev = (serialized.get("severity") or "").upper()
        if sev in grouped:
            grouped[sev].append(serialized)
        else:
            grouped["LOW"].append(serialized)
    return grouped


def get_date_filter(range_type: str):
    if range_type == "today":
        return "DATE(created_date) = CURRENT_DATE"
    elif range_type == "month":
        return "DATE_TRUNC('month', created_date) = DATE_TRUNC('month', CURRENT_DATE)"
    else:
        return "1=1"


def format_worksheet(ws):
    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)

    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    for col in ws.columns:
        max_length = 0
        col_letter = col[0].column_letter
        for cell in col:
            try:
                if cell.value:
                    max_length = max(max_length, len(str(cell.value)))
            except:
                pass
        ws.column_dimensions[col_letter].width = max_length + 3


class CustomJSONEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, (datetime, date)):
            return obj.isoformat()
        elif isinstance(obj, Decimal):
            return float(obj)
        return super().default(obj)


# ============================================================
# Pydantic Models
# ============================================================
class LoginRequest(BaseModel):
    username: str
    password: str


class LogoutRequest(BaseModel):
    username: str


class DistrictOut(BaseModel):
    district_id: int
    district_name: str


class DivisionOut(BaseModel):
    division_id: int
    division_name: str


class EscalateRequest(BaseModel):
    remark: Optional[str] = None
    escalated_by: Optional[str] = None


class SeverityUpdate(BaseModel):
    alert_id: int
    severity: str


class CancelUpdate(BaseModel):
    alert_id: int
    remark: str
    cancel_by: Optional[str] = None


class AlertThresholdUpdate(BaseModel):
    threshold_seconds: Optional[int] = None
    severity: Optional[str] = None
    priority: Optional[int] = None


# ============================================================
# Alert Thresholds & Worker
# ============================================================
async def get_active_thresholds():
    """Fetch active thresholds, cached for 30s."""
    query = """
        SELECT alert_type, amb_area, threshold_seconds, severity, priority
        FROM alert_thresholds
        WHERE is_active = TRUE
        ORDER BY priority ASC;
    """
    rows = await cached_query(query, fetch="all", ttl=30, db=database2)
    return [normalize_row(r) for r in rows]


async def fetch_and_merge_driver_parameters(incident_ids: list, rows: list):
    if not incident_ids or not rows:
        return rows
        
    try:
        placeholders = ", ".join([f":id{i}" for i in range(len(incident_ids))])
        params = {f"id{i}": incident_ids[i] for i in range(len(incident_ids))}
        
        query = f"""
            SELECT incident_id, acknowledge, start_from_base_loc, at_scene, 
                   patient_handover, back_to_base_loc
            FROM ems_driver_parameters
            WHERE incident_id IN ({placeholders})
        """
        mysql_rows = await database.fetch_all(query, params)
        
        mysql_map = {}
        for r in mysql_rows:
            rec_dict = dict(r)
            inc_id = str(rec_dict.get('incident_id'))
            if inc_id:
                mysql_map[inc_id] = rec_dict
            
    except Exception as e:
        logger.error(f"Failed to fetch ems_driver_parameters: {e}")
        return rows

    for row in rows:
        inc_id = str(row.get('inc_ref_id') or row.get('incident_id') or "")
        mysql_rec = mysql_map.get(inc_id)
        
        if mysql_rec:
            def _safe_str(val):
                if isinstance(val, datetime):
                    return val.strftime("%Y-%m-%d %H:%M:%S")
                return val

            if mysql_rec.get('acknowledge') and str(mysql_rec.get('acknowledge')) != '0000-00-00 00:00:00':
                row['acknowledge'] = _safe_str(mysql_rec['acknowledge'])

            if mysql_rec.get('start_from_base_loc') and str(mysql_rec.get('start_from_base_loc')) != '0000-00-00 00:00:00':
                row['start_from_base_loc'] = _safe_str(mysql_rec['start_from_base_loc'])

            if mysql_rec.get('at_scene') and str(mysql_rec.get('at_scene')) != '0000-00-00 00:00:00':
                row['at_scene'] = _safe_str(mysql_rec['at_scene'])

            if mysql_rec.get('patient_handover') and str(mysql_rec.get('patient_handover')) != '0000-00-00 00:00:00':
                row['patient_handover'] = _safe_str(mysql_rec['patient_handover'])

            if mysql_rec.get('back_to_base_loc') and str(mysql_rec.get('back_to_base_loc')) != '0000-00-00 00:00:00':
                row['back_to_base_loc'] = _safe_str(mysql_rec['back_to_base_loc'])
                
    return rows

async def fetch_mdt_login_status_batch(ambulance_numbers: list) -> dict:
    """
    MySQL ke ems_app_login_session table se latest login status fetch karta hai.
    Returns: { "MH12AB1234": "1", ... } (status '1' = Active, '2'/'None' = Inactive)
    """
    if not ambulance_numbers:
        return {}

    # Normalize ambulance numbers (spaces, hyphens, uppercase) for matching
    valid_ambs = [normalize_vehicle_number(a) for a in ambulance_numbers if a]
    if not valid_ambs:
        return {}

    # Remove duplicates to avoid SQL payload bloat
    unique_ambs = list(set(valid_ambs))
    placeholders = ", ".join([f":amb{i}" for i in range(len(unique_ambs))])
    params = {f"amb{i}": unique_ambs[i] for i in range(len(unique_ambs))}

    query = f"""
        SELECT vehicle_no, status, modify_sync_data
        FROM ems_app_login_session
        WHERE REPLACE(REPLACE(REPLACE(REPLACE(vehicle_no, ' ', ''), '-', ''), '.', ''), '_', '') IN ({placeholders})
        ORDER BY modify_sync_data DESC, id DESC
    """
    try:
        rows = await database.fetch_all(query, params)
    except Exception as e:
        logger.error(f"fetch_mdt_login_status_batch failed: {e}")
        return {}

    status_map = {}
    for r in rows:
        amb = normalize_vehicle_number(r["vehicle_no"]) # Normalize here too
        # Because of ORDER BY modify_sync_data DESC, the first occurrence is the latest
        if amb not in status_map:
            status_map[amb] = str(r["status"])

    return status_map


def resolve_alerts(row, thresholds):
    now = datetime.now(ist)

    def make_aware(dt):
        if dt and dt.tzinfo is None:
            return ist.localize(dt)
        return dt

    inc_dispatch_dt = make_aware(to_datetime(row.get("inc_datetime")))

    ack_dt       = make_aware(to_datetime(row.get("acknowledge")))
    start_dt     = make_aware(to_datetime(row.get("start_from_base_loc")))
    scene_dt     = make_aware(to_datetime(row.get("at_scene")))
    handover_dt  = make_aware(to_datetime(row.get("patient_handover")))
    back_base_dt = make_aware(to_datetime(row.get("back_to_base_loc")))

    ack_done       = ack_dt is not None
    start_done     = start_dt is not None
    scene_done     = scene_dt is not None
    back_base_done = back_base_dt is not None

    # MDT Login Status MySQL table (ems_app_login_session) se check hoga
    # Status '1' matlab logged in hai, warna logged out
    mdt_status = str(row.get("mdt_login_status") or "")
    mdt_not_found = mdt_status != '1'

    # ACK: sirf tab check karo jab acknowledge NAHI hua
    ack_sec = None
    if not ack_done and inc_dispatch_dt:
        ack_sec = (now - inc_dispatch_dt).total_seconds()

    # START: sirf tab check karo jab start NAHI hua
    start_sec = None
    if not start_done and inc_dispatch_dt:
        start_sec = (now - inc_dispatch_dt).total_seconds()

    # AT_SCENE: sirf tab check karo jab scene pe NAHI pohoncha
    scene_sec = None
    if not scene_done and inc_dispatch_dt:
        scene_sec = (now - inc_dispatch_dt).total_seconds()

    # BACK_TO_BASE: sirf tab check karo jab wapas NAHI aaya
    back_base_sec = None
    if not back_base_done and handover_dt:
        back_base_sec = (now - handover_dt).total_seconds()

    metric_map = {
        "ACK_DELAY":          ack_sec,
        "START_DELAY":        start_sec,
        "AT_SCENE_DELAY":     scene_sec,
        "BACK_TO_BASE_DELAY": back_base_sec,
    }

    matched_alerts = []
    seen_alert_types = set()

    for t in thresholds:
        if t["amb_area"] is not None and t["amb_area"] != row.get("amb_working_area"):
            continue

        alert_type = t["alert_type"]

        if alert_type in seen_alert_types:
            continue

        if alert_type == "MDT_NOT_LOGGED_IN":
            # FIX: Agar driver ne ACK kar liya hai, toh MDT login pakka hai. 
            # Agar ACK nahi hua hai, tabhi TURANT check karo ki MDT login hai ya nahi.
            if not ack_done and mdt_not_found:
                matched_alerts.append((alert_type, t["severity"]))
                seen_alert_types.add(alert_type)
            continue

        metric_value = metric_map.get(alert_type)
        threshold_val = int(t["threshold_seconds"] or 0)

        if threshold_val <= 0:
            continue

        if metric_value is None:
            continue

        if metric_value <= 0:
            continue

        if metric_value > threshold_val:
            matched_alerts.append((alert_type, t["severity"]))
            seen_alert_types.add(alert_type)

    return matched_alerts


async def rtm_alert_insert_worker():
    """Background worker that checks RTM dashboard and inserts alerts."""
    logger.info("RTM Alert Insert Worker STARTED")

    while True:
        try:
            if not await try_acquire_worker_leadership(RTM_WORKER_LOCK_KEY):
                await asyncio.sleep(5)
                continue

            query = """
                SELECT *
                FROM rtm_dashboard
                WHERE inc_datetime >= CURRENT_DATE
                  AND inc_datetime < CURRENT_DATE + INTERVAL '1 day'
                ORDER BY inc_datetime DESC
                LIMIT 1000;
            """

            rows = await cached_query(query, fetch="all", ttl=5, db=database2)
            thresholds = await get_active_thresholds()

            inc_ids = [r['inc_ref_id'] for r in rows if r.get('inc_ref_id')]
            rows = await fetch_and_merge_driver_parameters(inc_ids, rows)

            # NEW: Fetch MDT Login Status from MySQL ems_app_login_session
            amb_numbers = [r.get("ambulance_no") for r in rows if r.get("ambulance_no")]
            mdt_status_map = await fetch_mdt_login_status_batch(amb_numbers)

            # NEW: Aaj ke un incidents ki list nikalo jinka MDT_NOT_LOGGED_IN alert pehle se ban chuka hai
            # Taaki us incident ka koi aur alert (ACK/START/AT_SCENE) aage generate na ho
            mdt_incidents = set()
            if inc_ids:
                try:
                    ph = ", ".join([f":id{i}" for i in range(len(inc_ids))])
                    params_mdt = {f"id{i}": str(inc_ids[i]).strip() for i in range(len(inc_ids))}
                    mdt_check_query = f"""
                        SELECT DISTINCT incident_id 
                        FROM central_alerts 
                        WHERE alert_type = 'MDT_NOT_LOGGED_IN' 
                        AND inc_datetime >= CURRENT_DATE
                        AND incident_id IN ({ph})
                    """
                    mdt_rows = await database2.fetch_all(mdt_check_query, params_mdt)
                    for mr in mdt_rows:
                        mdt_incidents.add(str(mr["incident_id"]).strip())
                except Exception as e:
                    logger.error(f"Failed to fetch existing MDT incidents: {e}")

            for row in rows:
                try:
                    # Attach latest login status to the row before normalize (Normalize vehicle no here too)
                    amb_val = normalize_vehicle_number(row.get("ambulance_no"))
                    row['mdt_login_status'] = mdt_status_map.get(amb_val) 
                    
                    row = normalize_row(row)
                    
                    inc_ref_id = str(row.get("inc_ref_id") or "").strip()
                    
                    # NEW: Agar is incident ka MDT_NOT_LOGGED_IN alert pehle hi ban chuka hai, toh skip karo
                    if inc_ref_id and inc_ref_id in mdt_incidents:
                        continue

                    alerts = resolve_alerts(row, thresholds)
                    if not alerts:
                        continue
                        
                    # NEW: Agar is cycle me MDT_NOT_LOGGED_IN alert ban raha hai, 
                    # toh baaki alerts ko is list se hata do, sirf MDT alert hi insert hoga
                    has_mdt_alert = any(a[0] == "MDT_NOT_LOGGED_IN" for a in alerts)
                    if has_mdt_alert:
                        alerts = [a for a in alerts if a[0] == "MDT_NOT_LOGGED_IN"]
                        mdt_incidents.add(inc_ref_id) # Add to set so we don't generate others in this run

                    for alert_type, severity in alerts:

                        # ============================================
                        # RACE CONDITION FIX:
                        # ============================================
                        inc_id = row.get("inc_ref_id")
                        amb_area = row.get("amb_working_area")
                        inc_dt = to_datetime(row.get("inc_datetime"))

                        fresh = await database.fetch_one(
                            """
                            SELECT acknowledge, start_from_base_loc, at_scene,
                                   patient_handover, back_to_base_loc
                            FROM ems_driver_parameters
                            WHERE incident_id = :inc_id
                            """,
                            {"inc_id": inc_id}
                        )

                        if fresh:
                            fresh_dict = dict(fresh)

                            def is_valid_dt(val):
                                if not val:
                                    return False
                                if str(val) == '0000-00-00 00:00:00':
                                    return False
                                return True

                            def to_aware_dt(val):
                                if not val:
                                    return None
                                if isinstance(val, datetime):
                                    dt = val
                                else:
                                    dt = to_datetime(str(val))
                                if dt and dt.tzinfo is None:
                                    return ist.localize(dt)
                                return dt

                            def within_sla(action_val, base_dt, threshold_sec):
                                if not is_valid_dt(action_val):
                                    return False
                                if not base_dt or threshold_sec <= 0:
                                    return False

                                action_aware = to_aware_dt(action_val)
                                base_aware = to_aware_dt(base_dt)

                                if not action_aware or not base_aware:
                                    return False

                                elapsed = (action_aware - base_aware).total_seconds()

                                return 0 < elapsed <= threshold_sec

                            def get_threshold(a_type, a_area, thresh_list):
                                for t in thresh_list:
                                    if t["alert_type"] != a_type:
                                        continue
                                    t_area = t.get("amb_area")
                                    if t_area is not None and str(t_area) != str(a_area):
                                        continue
                                    return int(t.get("threshold_seconds") or 0)
                                return 0

                            handover_raw = fresh_dict.get("patient_handover")
                            handover_dt = to_aware_dt(handover_raw) if is_valid_dt(handover_raw) else None

                            skip_alert = False

                            if alert_type == "ACK_DELAY":
                                ack_val = fresh_dict.get("acknowledge")
                                threshold = get_threshold("ACK_DELAY", amb_area, thresholds)
                                if within_sla(ack_val, inc_dt, threshold):
                                    skip_alert = True
                                    logger.info(
                                        f"RACE CONDITION CAUGHT — ACK_DELAY skip: "
                                        f"inc_id={inc_id}, ack={ack_val}, "
                                        f"inc_dt={inc_dt}, threshold={threshold}s"
                                    )

                            elif alert_type == "START_DELAY":
                                start_val = fresh_dict.get("start_from_base_loc")
                                threshold = get_threshold("START_DELAY", amb_area, thresholds)
                                if within_sla(start_val, inc_dt, threshold):
                                    skip_alert = True
                                    logger.info(
                                        f"RACE CONDITION CAUGHT — START_DELAY skip: "
                                        f"inc_id={inc_id}, start={start_val}, "
                                        f"inc_dt={inc_dt}, threshold={threshold}s"
                                    )

                            elif alert_type == "AT_SCENE_DELAY":
                                scene_val = fresh_dict.get("at_scene")
                                threshold = get_threshold("AT_SCENE_DELAY", amb_area, thresholds)
                                if within_sla(scene_val, inc_dt, threshold):
                                    skip_alert = True
                                    logger.info(
                                        f"RACE CONDITION CAUGHT — AT_SCENE_DELAY skip: "
                                        f"inc_id={inc_id}, scene={scene_val}, "
                                        f"inc_dt={inc_dt}, threshold={threshold}s"
                                    )

                            elif alert_type == "BACK_TO_BASE_DELAY":
                                back_val = fresh_dict.get("back_to_base_loc")
                                threshold = get_threshold("BACK_TO_BASE_DELAY", amb_area, thresholds)
                                if within_sla(back_val, handover_dt, threshold):
                                    skip_alert = True
                                    logger.info(
                                        f"RACE CONDITION CAUGHT — BACK_TO_BASE_DELAY skip: "
                                        f"inc_id={inc_id}, back={back_val}, "
                                        f"handover_dt={handover_dt}, threshold={threshold}s"
                                    )

                            if skip_alert:
                                continue

                        # ============================================
                        # Ab safe hai — insert karo
                        # ============================================
                        params = {
                            "alert_type": alert_type,
                            "incident_id": row.get("inc_ref_id"),
                            "system_type": row.get("inc_system_type"),
                            "severity": severity,
                            "ambulance_no": row.get("ambulance_no"),
                            "remark": f"{alert_type} threshold breached",
                            "division": row.get("division_name"),
                            "district": row.get("district_name"),
                            "inc_latitude": to_float(row.get("inc_lat")),
                            "inc_longitude": to_float(row.get("inc_long")),
                            "amb_lat": to_float(row.get("gps_amb_lat")),
                            "amb_long": to_float(row.get("gps_amb_log")),
                            "inc_datetime": to_datetime(row.get("inc_datetime")),
                            "pilot_name": row.get("pilot_name"),
                            "pilot_mobile": to_int(row.get("pilot_mobile")),
                            "paramedic_name": row.get("paramedic_name"),
                            "paramedic_mobile": to_int(row.get("paramedic_mobile")),
                        }

                        inserted_row = await database2.fetch_one(
                            """
                            INSERT INTO central_alerts (
                                alert_type, incident_id, system_type, severity,
                                ambulance_no, remark, division, district,
                                inc_latitude, inc_longitude, amb_lat, amb_long,
                                inc_datetime, pilot_name, pilot_mobile,
                                paramedic_name, paramedic_mobile
                            )
                            VALUES (
                                :alert_type, :incident_id, :system_type, :severity,
                                :ambulance_no, :remark, :division, :district,
                                :inc_latitude, :inc_longitude, :amb_lat, :amb_long,
                                :inc_datetime, :pilot_name, :pilot_mobile,
                                :paramedic_name, :paramedic_mobile
                            )
                            ON CONFLICT (incident_id, alert_type) DO NOTHING
                            RETURNING *
                            """,
                            params
                        )

                        if inserted_row:
                            inserted_dict = serialize_row(inserted_row)
                            try:
                                await broadcast_new_central_alert(inserted_dict)
                            except Exception as b_err:
                                logger.error(
                                    f"Broadcast failed for incident_id={params.get('incident_id')}: {b_err}"
                                )

                except Exception as row_err:
                    logger.warning(f"Row error (incident_id={row.get('inc_ref_id')}): {row_err}")
                    continue

        except Exception as e:
            logger.exception(f"RTM Alert Worker Error: {e}")

        await asyncio.sleep(5)

########################################################################################

MAPPED_COLUMNS = {
    "amb_no", "amb_default_mobile", "caller_no",
    "hp_name", "challenge_val", "meaning", "denial_remark",
    "added_by", "added_date", "call_id"
}
 
FORCED_DEFAULTS = {
    "alert_type": "incident denial",
}
 
_required_defaults_cache = None
 
DENIAL_WORKER_LOCK_KEY = "denial_worker_leader_lock"
DENIAL_WORKER_LOCK_TTL_MS = 15000
_worker_instance_id = str(uuid.uuid4())
 
 
async def try_acquire_denial_worker_leadership() -> bool:
    acquired = await redis_client.set(
        DENIAL_WORKER_LOCK_KEY,
        _worker_instance_id,
        nx=True,
        px=DENIAL_WORKER_LOCK_TTL_MS
    )
    if acquired:
        return True
 
    current_holder = await redis_client.get(DENIAL_WORKER_LOCK_KEY)
    if isinstance(current_holder, bytes):
        current_holder = current_holder.decode()
 
    if current_holder == _worker_instance_id:
        await redis_client.pexpire(DENIAL_WORKER_LOCK_KEY, DENIAL_WORKER_LOCK_TTL_MS)
        return True
 
    return False
 
RTM_WORKER_LOCK_KEY = "rtm_worker_leader_lock"
NOTIFIER_WORKER_LOCK_KEY = "notifier_worker_leader_lock"
RECON_WORKER_LOCK_KEY = "audit_recon_leader_lock"
WORKER_LOCK_TTL_MS = 30000

async def try_acquire_worker_leadership(lock_key: str) -> bool:
    acquired = await redis_client.set(
        lock_key,
        _worker_instance_id,
        nx=True,
        px=WORKER_LOCK_TTL_MS
    )
    if acquired:
        return True
    
    current = await redis_client.get(lock_key)
    if isinstance(current, bytes):
        current = current.decode()
        
    if current == _worker_instance_id:
        await redis_client.pexpire(lock_key, WORKER_LOCK_TTL_MS)
        return True
        
    return False


async def get_required_default_columns():
    global _required_defaults_cache
 
    if _required_defaults_cache is not None:
        return _required_defaults_cache
 
    rows = await database2.fetch_all(
        """
        SELECT column_name, data_type
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'denial_escalation_master'
          AND is_nullable = 'NO'
          AND column_default IS NULL
        """
    )
 
    defaults = {}
    for r in rows:
        col = r["column_name"]
        dtype = r["data_type"]
 
        if col in MAPPED_COLUMNS or col in ("id", "mysql_id") or col in FORCED_DEFAULTS:
            continue
 
        if dtype in ("integer", "bigint", "smallint", "numeric"):
            defaults[col] = 0
        elif dtype == "boolean":
            defaults[col] = False
        elif dtype in ("character varying", "text", "varchar", "char"):
            defaults[col] = ""
        elif dtype in ("timestamp without time zone", "timestamp with time zone", "date"):
            defaults[col] = datetime.utcnow()
        else:
            defaults[col] = None
 
    _required_defaults_cache = defaults
    logger.info(f"Denial worker: required NOT NULL defaults resolved -> {defaults}")
    return defaults
 
 
async def denial_complaints_insert_worker():
    logger.info(f"Denial Complaints Insert Worker STARTED (instance={_worker_instance_id})")
    while True:
        try:
            is_leader = await try_acquire_denial_worker_leadership()
            if not is_leader:
                await asyncio.sleep(5)
                continue
            required_defaults = await get_required_default_columns()
            
            query = """
                SELECT 
                    edc.id, edc.call_id, edc.amb_no, edc.amb_default_mobile, edc.caller_no, 
                    edc.hp_name, edc.challenge_val, edc.denial_remark, 
                    edc.added_by, edc.added_date, 
                    dr.meaning AS reason_meaning, 
                    dist.dst_name AS dst_name 
                FROM ems_denial_complaints edc 
                LEFT JOIN ems_denial_reason dr  
                    ON edc.meaning = dr.id 
                LEFT JOIN ems_mas_districts dist  
                    ON edc.amb_district = dist.dst_code 
                WHERE YEAR(edc.added_date) = YEAR(NOW()) 
                  AND MONTH(edc.added_date) = MONTH(NOW()) 
                ORDER BY edc.added_date DESC 
                LIMIT 1000; 
            """
            rows = await database.fetch_all(query)

            logger.info("=" * 60)
            logger.info(f"Denial worker: MySQL returned {len(rows)} rows (current month filter)")

            if len(rows) == 0:
                try:
                    sample = await database.fetch_one(
                        "SELECT MIN(added_date) AS min_dt, MAX(added_date) AS max_dt, "
                        "COUNT(*) AS total FROM ems_denial_complaints"
                    )
                    if sample:
                        logger.warning(
                            f"Denial worker: 0 rows for current month! "
                            f"Table has min_date={sample['min_dt']}, "
                            f"max_date={sample['max_dt']}, total_rows={sample['total']}"
                        )
                except Exception as e:
                    logger.error(f"Denial worker: sample date check failed: {e}")
                await asyncio.sleep(10)
                continue

            for idx, r in enumerate(rows[:3]):
                try:
                    d = dict(r)
                    logger.info(
                        f"Denial worker: sample row {idx} -> "
                        f"id={d.get('id')!r}, "
                        f"call_id={d.get('call_id')!r}, "
                        f"amb_no={d.get('amb_no')!r}, "
                        f"reason_meaning={d.get('reason_meaning')!r}, "
                        f"dst_name={d.get('dst_name')!r}, "
                        f"added_date={d.get('added_date')!r}"
                    )
                except Exception as e:
                    logger.error(f"Denial worker: sample log error: {e}")

            inserted_count = 0
            skipped_existing = 0
            skipped_no_id = 0
            failed_insert = 0
            failed_examples = []

            for row in rows:
                try:
                    d = dict(row)
                    mysql_id = d.get("id")

                    if not mysql_id:
                        skipped_no_id += 1
                        continue

                    existing = await database2.fetch_one(
                        """
                        SELECT id 
                        FROM denial_escalation_master 
                        WHERE mysql_id = :mysql_id 
                        """,
                        {"mysql_id": mysql_id}
                    )

                    if existing:
                        skipped_existing += 1
                        continue

                    call_id_val = d.get("call_id")
                    alert_count = 0
                    
                    if call_id_val:
                        count_row = await database2.fetch_one(
                            "SELECT COUNT(*) AS cnt FROM denial_escalation_master WHERE call_id = :call_id",
                            {"call_id": call_id_val}
                        )
                        alert_count = count_row["cnt"] if count_row else 0

                    if alert_count == 0:
                        severity = "LOW"
                    elif alert_count == 1:
                        severity = "MEDIUM"
                    elif alert_count == 2:
                        severity = "HIGH"
                    else:
                        severity = "CRITICAL"

                    params = {
                        "id": mysql_id,
                        "mysql_id": mysql_id,
                        "call_id": call_id_val,
                        "amb_no": d.get("amb_no"),
                        "amb_default_mobile": d.get("amb_default_mobile"),
                        "caller_no": d.get("caller_no"),
                        "hp_name": d.get("hp_name"),
                        "challenge_val": d.get("challenge_val"),
                        "meaning": d.get("reason_meaning"), 
                        "dst_name": d.get("dst_name"),       
                        "denial_remark": d.get("denial_remark"),
                        "added_by": d.get("added_by"),
                        "added_date": d.get("added_date"),
                        "severity": severity, 
                    }

                    params.update(required_defaults)
                    params.update(FORCED_DEFAULTS)

                    columns = ", ".join(params.keys())
                    placeholders = ", ".join(f":{k}" for k in params.keys())

                    await database2.execute(
                        f"""
                        INSERT INTO denial_escalation_master ({columns}) 
                        VALUES ({placeholders}) 
                        """,
                        params
                    )
                    inserted_count += 1

                    try:
                        await broadcast_new_escalation(
                            call_id=call_id_val,
                            denial_record={
                                "id":                mysql_id,
                                "mysql_id":          mysql_id,
                                "call_id":           call_id_val,
                                "amb_no":            d.get("amb_no"),
                                "amb_default_mobile": d.get("amb_default_mobile"),
                                "caller_no":         d.get("caller_no"),
                                "hp_name":           d.get("hp_name"),
                                "challenge_val":     d.get("challenge_val"),
                                "meaning":           d.get("reason_meaning"), 
                                "dst_name":          d.get("dst_name"),       
                                "denial_remark":     d.get("denial_remark"),
                                "alert_type":        "incident denial",
                                "added_by":          d.get("added_by"),
                                "added_date":        d.get("added_date").isoformat() if d.get("added_date") else None,
                                "severity":          severity, 
                            },
                        )
                    except Exception as b_err:
                        logger.error(f"Denial worker: broadcast failed for id={mysql_id}: {b_err}")

                except Exception as row_err:
                    failed_insert += 1
                    if len(failed_examples) < 5:
                        try:
                            d_err = dict(row)
                            failed_examples.append({
                                "id": d_err.get("id"),
                                "call_id": d_err.get("call_id"),
                                "amb_no": d_err.get("amb_no"),
                                "error": str(row_err),
                            })
                        except Exception:
                            failed_examples.append({"error": str(row_err)})
                    continue

            logger.info(
                f"Denial worker SUMMARY: "
                f"fetched={len(rows)}, "
                f"inserted={inserted_count}, "
                f"existing={skipped_existing}, "
                f"no_id={skipped_no_id}, "
                f"failed={failed_insert}"
            )

            if failed_examples:
                logger.warning(
                    f"Denial worker: failed insert examples -> {failed_examples}"
                )

            if inserted_count:
                logger.info(f"Denial worker: ✅ inserted {inserted_count} new rows")

        except Exception as e:
            logger.error(f"Denial Complaints Insert Worker Error: {e}", exc_info=True)

        await asyncio.sleep(10)
 

# ============================================================
# Connection Manager
# ============================================================
class ConnectionManager:
    def __init__(self):
        self.active_connections: dict[WebSocket, dict] = {}

    async def connect(self, websocket: WebSocket, user_id: str):
        await websocket.accept()
        self.active_connections[websocket] = {
            "user_id": user_id,
            "queue": asyncio.Queue(maxsize=WS_QUEUE_MAX_SIZE),
            "last_seen": time.time(),
        }
        return self.active_connections[websocket]

    def disconnect(self, websocket: WebSocket):
        self.active_connections.pop(websocket, None)

    async def safe_send(self, websocket: WebSocket, payload: dict):
        try:
            await websocket.send_json(payload)
            return True
        except Exception as e:
            logger.warning(f"Send failed, disconnecting: {e}")
            self.disconnect(websocket)
            return False

    def broadcast(self, payload: dict):
        try:
            asyncio.create_task(publish_to_redis("central_alerts_channel", payload))
        except Exception as e:
            logger.error(f"Broadcast (Redis publish) failed: {e}")


manager = ConnectionManager()


# ============================================================
# Central Alerts Payload Helper
# ============================================================
async def _fetch_alerts_payload(incident_id=None, filter_date=None):
    conditions = []
    params = {}

    if incident_id:
        conditions.append("incident_id = :incident_id")
        params["incident_id"] = str(incident_id)
    elif filter_date:
        start_dt = datetime.strptime(filter_date, "%Y-%m-%d")
        end_dt = start_dt + timedelta(days=1)
        conditions.append("created_date >= :start_date AND created_date < :end_date")
        params["start_date"] = start_dt
        params["end_date"] = end_dt
    else:
        conditions.append("inc_datetime >= CURRENT_DATE AND inc_datetime < CURRENT_DATE + INTERVAL '1 day'")

    where_clause = " AND ".join(conditions)
    limit_clause = ""
    if not incident_id and not filter_date:
        limit_clause = "LIMIT 500"

    query = f"""
        SELECT * FROM central_alerts
        WHERE {where_clause}
        ORDER BY inc_datetime DESC
        {limit_clause}
    """

    if filter_date:
        rows = await database2.fetch_all(query, params)
    else:
        rows = await cached_query(query, params=params, ttl=3, fetch="all", db=database2)

    today_all = [serialize_row(r) for r in rows]
    by_severity = group_by_severity(rows)

    count_rows = await cached_query(
        f"""
        SELECT system_type, severity, COUNT(*) AS total
        FROM central_alerts
        WHERE {where_clause}
          AND escalate_status = '1'
          AND system_type IN ('108', '102')
        GROUP BY system_type, severity
        """,
        params=params,
        ttl=3,
        fetch="all",
        db=database2,
    ) or []

    counts = {"total": {"108": 0, "102": 0}, "severity": {"108": {}, "102": {}}}
    for r in count_rows:
        sys_t = r["system_type"]
        sev = r["severity"]
        counts["total"][sys_t] += r["total"]
        counts["severity"][sys_t][sev] = r["total"]

    return {
        "type": "ALL_ALERTS",
        "data": {
            "today_all": today_all,
            "by_severity": by_severity,
            "counts": counts,
        },
    }


# ============================================================
# Alert WebSocket Notifier
# ============================================================
last_sent_updated = None
last_sent_alert_id = None


async def alert_ws_notifier():
    global last_sent_updated, last_sent_alert_id
    print("🚀 Alert WebSocket Notifier STARTED")
    
    last_broadcast_time = 0

    while True:
        try:
            if not await try_acquire_worker_leadership(NOTIFIER_WORKER_LOCK_KEY):
                await asyncio.sleep(1)
                continue

            if last_sent_updated is None:
                row = await database2.fetch_one(
                    """
                    SELECT alert_id, COALESCE(updated_date, created_date) AS last_time
                    FROM central_alerts
                    ORDER BY COALESCE(updated_date, created_date) DESC, alert_id DESC
                    LIMIT 1
                    """
                )
                if row:
                    last_sent_updated = row["last_time"]
                    last_sent_alert_id = row["alert_id"]

            else:
                rows = await database2.fetch_all(
                    """
                    SELECT *
                    FROM central_alerts
                    WHERE (COALESCE(updated_date, created_date) > :last_time)
                       OR (COALESCE(updated_date, created_date) = :last_time AND alert_id > :last_id)
                    ORDER BY COALESCE(updated_date, created_date) ASC, alert_id ASC
                    """,
                    {
                        "last_time": last_sent_updated,
                        "last_id": last_sent_alert_id
                    }
                )

                if rows:
                    last_row = rows[-1]
                    last_sent_updated = last_row["updated_date"] if last_row["updated_date"] else last_row["created_date"]
                    last_sent_alert_id = last_row["alert_id"]

                    now = time.time()
                    if now - last_broadcast_time > 2:
                        full_payload = await _fetch_alerts_payload()
                        manager.broadcast(full_payload)
                        last_broadcast_time = now
                        print(f"📡 WS sent ALL_ALERTS update ({len(rows)} changes detected)")
                    else:
                        print(f"⏳ Throttled broadcast for {len(rows)} changes (saving CPU)")

        except Exception as e:
            print("❌ Alert WS Notifier Error:", e)

        await asyncio.sleep(0.5)


async def run_notifier_with_restart():
    while True:
        try:
            logger.info("Starting alert_ws_notifier...")
            await alert_ws_notifier()
        except asyncio.CancelledError:
            logger.info("Notifier cancelled, exiting wrapper")
            break
        except Exception as e:
            logger.exception(f"Notifier CRASHED — restarting in 5s: {e}")
            await asyncio.sleep(5)


async def run_worker_with_restart():
    while True:
        try:
            logger.info("Starting rtm_alert_insert_worker...")
            await rtm_alert_insert_worker()
        except asyncio.CancelledError:
            logger.info("Worker cancelled, exiting wrapper")
            break
        except Exception as e:
            logger.exception(f"Worker CRASHED — restarting in 5s: {e}")
            await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global alert_worker_task, notifier_task, redis_sub_task, denial_worker_task
    global esc_bump_task, reconciliation_task
    global fuel_level_task, fuel_drain_task, fuel_bump_task

    await database.connect()
    await database2.connect()
    await init_redis()

    try:
        firebase_admin.get_app()
        logger.info("Firebase Admin SDK already initialized")
    except ValueError:
        try:
            cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "/home/jaesadmin/firebase-creds.json")
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)
            logger.info(f"Firebase Admin SDK initialized with {cred_path}")
        except Exception as e:
            logger.error(f"Firebase Admin init failed: {e}")

    alert_worker_task = asyncio.create_task(run_worker_with_restart())
    notifier_task = asyncio.create_task(run_notifier_with_restart())
    redis_sub_task = asyncio.create_task(redis_subscriber())
    denial_worker_task = asyncio.create_task(denial_complaints_insert_worker())
    esc_bump_task = asyncio.create_task(escalation_level_bump_watcher())
    reconciliation_task = asyncio.create_task(audit_table_reconciliation_worker())
    fuel_level_task = asyncio.create_task(fuel_level_tracking_worker())
    fuel_drain_task = asyncio.create_task(fuel_drain_tracking_worker())
    fuel_bump_task = asyncio.create_task(fuel_alert_bump_worker())

    logger.info("Application STARTED — all workers + escalation bump watcher running")

    yield

    for t in [alert_worker_task, notifier_task, redis_sub_task, denial_worker_task, esc_bump_task, reconciliation_task,fuel_level_task, fuel_drain_task, fuel_bump_task]:
        if t:
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass

    if redis_client:
        await redis_client.close()
    if database.is_connected:
        await database.disconnect()
    if database2.is_connected:
        await database2.disconnect()

    logger.info("Application STOPPED")


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in ALLOWED_ORIGINS],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

router = APIRouter()
app.include_router(router)


@app.post("/login")
async def login_user(data: LoginRequest):
    username = data.username
    password = data.password
    password_md5 = hashlib.md5(password.encode()).hexdigest()

    query = """
        SELECT clg_group, clg_is_login
        FROM ems_colleague
        WHERE clg_ref_id = :username AND clg_password = :password
    """
    result = await database.fetch_one(query, {"username": username, "password": password_md5})

    if not result:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    update_query = """
        UPDATE ems_colleague SET clg_is_login = 'yes' WHERE clg_ref_id = :username
    """
    await database.execute(update_query, {"username": username})
    token = generate_token(username)

    return {"message": "Login successful", "status": "success", "username": username, "token": token}


@app.post("/logout")
async def logout_user(user_id: str = Depends(verify_token)):
    update_query = """
        UPDATE ems_colleague
        SET clg_is_login = 'no'
        WHERE clg_ref_id = :username
    """
    await database.execute(update_query, {"username": user_id})

    return {"message": "Logout successful", "status": "success"}


@app.get("/api/districts", response_model=List[DistrictOut])
async def get_districts(division_id: Optional[int] = Query(None)):
    if division_id is not None:
        query = """
            SELECT dst_code, dst_name
            FROM ems_mas_districts
            WHERE div_id = :division_id
            AND dstis_deleted = '0'
            ORDER BY dst_name
        """
        rows = await cached_query(query, {"division_id": division_id}, ttl=10)
    else:
        query = """
            SELECT dst_code, dst_name
            FROM ems_mas_districts
            WHERE dstis_deleted = '0'
            ORDER BY dst_name
        """
        rows = await cached_query(query, ttl=10)

    districts = [
        DistrictOut(district_id=row["dst_code"], district_name=row["dst_name"])
        for row in rows
    ]
    return districts


@app.get("/api/division", response_model=List[DivisionOut])
async def get_divisions():
    query = """
        SELECT div_code, div_name
        FROM ems_mas_division
        ORDER BY div_name
    """
    rows = await database.fetch_all(query)

    division = [
        DivisionOut(division_id=row["div_code"], division_name=row["div_name"])
        for row in rows
    ]
    return division


@app.get("/api/ambulance-list")
async def get_ambulance_list():
    query = """
        SELECT
            a.amb_rto_register_no AS ambulance_number,
            d.dst_name AS district_name,
            a.amb_district AS dst_code
        FROM ems_ambulance a
        LEFT JOIN ems_mas_districts d
            ON a.amb_district = d.dst_code
        WHERE a.amb_rto_register_no IS NOT NULL
        ORDER BY d.dst_name, a.amb_rto_register_no;
    """

    rows = await cached_query(query, ttl=30, fetch="all")
    if not rows:
        return {"status": "error", "message": "No ambulances found"}

    result = [
        {
            "ambulance_number": row["ambulance_number"],
            "district_name": row["district_name"],
            "dst_code": row["dst_code"]
        }
        for row in rows
    ]

    return {"status": "success", "count": len(result), "data": result}


@app.websocket("/ws/rtm_dashboard")
async def rtm_dashboard_ws(websocket: WebSocket):
    user_id = await verify_jwt_token(websocket.query_params.get("token"))
    if not user_id:
        logger.warning("RTM Dashboard WS rejected: invalid or missing token")
        await websocket.close(code=1008)
        return
    await websocket.accept()

    prev_data = None
    last_filter = {}
    last_filter_hash = None

    try:
        while True:
            try:
                msg = await asyncio.wait_for(
                    websocket.receive_json(), timeout=0.5
                )
                if msg:
                    last_filter = msg
            except asyncio.TimeoutError:
                pass

            if not last_filter:
                await asyncio.sleep(0.2)
                continue

            inc_ref_id = last_filter.get("inc_ref_id")
            if not inc_ref_id:
                continue

            current_filter_hash = hash_filter(last_filter)
            if current_filter_hash == last_filter_hash:
                await asyncio.sleep(0.2)
                continue

            last_filter_hash = current_filter_hash

            where_sql = "WHERE 1=1"
            params = {}

            where_sql += " AND inc_ref_id = :inc_ref_id"
            params["inc_ref_id"] = inc_ref_id

            if last_filter.get("dst_code"):
                where_sql += " AND dst_code = :dst_code"
                params["dst_code"] = last_filter["dst_code"]

            if last_filter.get("ambulance_no"):
                where_sql += " AND ambulance_no = :ambulance_no"
                params["ambulance_no"] = last_filter["ambulance_no"]

            query = f"""
                SELECT
                    inc_ref_id,
                    ambulance_no,
                    dst_code,
                    district_name,
                    base_location_name,
                    call_type,
                    caller_mobile,
                    pilot_name,
                    pilot_mobile,
                    paramedic_name,
                    paramedic_mobile,
                    assigned_time,
                    parameter_count,
                    inc_dispatch_time,
                    inc_recive_time,
                    inc_datetime,
                    acknowledge,
                    start_from_base_loc,
                    acknowledge_duration,
                    start_from_base_duration,
                    at_scene,
                    at_scene_duration,
                    wait_time_at_scene_duration,
                    from_scene,
                    start_from_scene_duration,
                    enroute_to_hospital_duration,
                    at_hospital,
                    at_hospital_duration,
                    patient_handover,
                    handover_duration,
                    back_to_base_loc,
                    back_to_base_duration,
                    inc_pcr_status,
                    clg_is_login,
                    destination_hospital_id,
                    rec_hospital_name,
                    hospital_id,
                    amb_working_area,
                    pilot_parameters,
                    is_validate,
                    trip,
                    remark,
                    pilot_login_out,
                    emso_login_out,
                    amb_type
                FROM rtm_dashboard
                {where_sql}
                ORDER BY inc_datetime::timestamp DESC
                LIMIT 1
            """

            rows = await cached_query(
                query,
                params=params,
                fetch="all",
                ttl=2,
                db=database2
            )

            data = [normalize_row(r) for r in rows] if rows else []

            # NEW: MySQL ems_app_login_session table se real-time MDT login status fetch karke overwrite karo
            if data and data[0].get("ambulance_no"):
                amb_val = normalize_vehicle_number(data[0]["ambulance_no"])
                try:
                    mdt_status_map = await fetch_mdt_login_status_batch([amb_val])
                    status = mdt_status_map.get(amb_val)
                    
                    if status == "1":
                        data[0]["pilot_login_out"] = "Yes"
                    else:
                        data[0]["pilot_login_out"] = "No"
                except Exception as e:
                    logger.error(f"RTM WS: Failed to fetch MDT login status for {amb_val}: {e}")

            if data != prev_data:
                await websocket.send_json({"latest_records": data})
                prev_data = data

    except WebSocketDisconnect:
        logger.info("RTM Dashboard WebSocket disconnected")


@app.websocket("/ws/rtm_alerts")
async def rtm_alerts_ws(websocket: WebSocket):
    await websocket.accept()
    prev_alerts = None

    try:
        while True:
            query = """
                SELECT *
                FROM rtm_dashboard
                WHERE EXTRACT(YEAR FROM inc_datetime) = 2026
                ORDER BY inc_datetime DESC
                LIMIT 200
            """

            rows = await cached_query(
                query,
                fetch="all",
                ttl=5,
                db=database2
            )

            alerts = []

            for row in rows:
                row = normalize_row(row)

                inc_dispatch_sec = hhmmss_to_seconds(row.get("inc_dispatch_time"))
                acknowledge_sec = hhmmss_to_seconds(row.get("acknowledge_duration"))
                start_base_sec = hhmmss_to_seconds(row.get("start_from_base_duration"))
                at_scene_sec = hhmmss_to_seconds(row.get("at_scene_duration"))

                amb_area = row.get("amb_working_area")

                is_alert = False

                if inc_dispatch_sec > 150:
                    is_alert = True
                elif acknowledge_sec > 30:
                    is_alert = True
                elif start_base_sec > 120:
                    is_alert = True
                elif amb_area == "1" and at_scene_sec > 1500:
                    is_alert = True
                elif amb_area == "2" and at_scene_sec > 1080:
                    is_alert = True

                if is_alert:
                    alerts.append(row)

            if alerts != prev_alerts:
                await websocket.send_json({
                    "year": 2026,
                    "alert_count": len(alerts),
                    "alerts": alerts
                })
                prev_alerts = alerts

            await asyncio.sleep(3)

    except WebSocketDisconnect:
        logger.info("RTM Alert WebSocket disconnected")


MAX_CONSECUTIVE_RECV_ERRORS = 5  
RECV_ERROR_WINDOW = 10           

def _bump_error(consecutive_errors: int, first_error_ts):
    now = time.monotonic()
    if first_error_ts is None or now - first_error_ts > RECV_ERROR_WINDOW:
        return 1, now
    return consecutive_errors + 1, first_error_ts

@app.websocket("/ws/central_alerts")
async def central_alerts_ws(websocket: WebSocket):

    user_id = await verify_jwt_token(websocket.query_params.get("token"))
    if not user_id:
        await websocket.accept()
        await websocket.send_json({
            "type": "ERROR",
            "status": 401,
            "message": "Invalid or expired token. Please login again."
        })
        await websocket.close(code=1008)
        return

    conn_info = await manager.connect(websocket, user_id)
    queue = conn_info["queue"]

    print("🔌 WebSocket client connected")

    try:
        rows = await cached_query(
            """
            SELECT c.*, af.status AS alert_flow_status
            FROM central_alerts c
            LEFT JOIN LATERAL (
                SELECT status
                FROM alert_escalation_flow
                WHERE alert_id = c.alert_id
                LIMIT 1
            ) af ON TRUE
            WHERE c.inc_datetime >= CURRENT_DATE
              AND c.inc_datetime < CURRENT_DATE + INTERVAL '1 day'
            ORDER BY c.inc_datetime DESC, c.alert_id DESC
            LIMIT 1000
            """,
            ttl=3,
            fetch="all",
            db=database2
        )

        today_all = [serialize_row(r) for r in rows]
        by_severity = group_by_severity(rows)

        count_rows = await cached_query(
            """
            SELECT
                system_type,
                severity,
                COUNT(*) AS total
            FROM central_alerts
            WHERE inc_datetime >= CURRENT_DATE
              AND inc_datetime < CURRENT_DATE + INTERVAL '1 day'
              AND escalate_status = '1'
              AND system_type IN ('108', '102')
            GROUP BY system_type, severity
            """,
            ttl=3,
            fetch="all",
            db=database2
        )

        counts = {
            "total": {"108": 0, "102": 0},
            "severity": {"108": {}, "102": {}}
        }

        for r in count_rows:
            system = r["system_type"]
            severity = r["severity"]
            total = r["total"]

            counts["total"][system] += total
            counts["severity"][system][severity] = total

        await manager.safe_send(websocket, {
            "type": "ALL_ALERTS",
            "data": {
                "today_all": today_all,
                "by_severity": by_severity,
                "counts": counts
            }
        })

        print("📤 Sent ALL_ALERTS on connect")

        current_filter = {}

        async def ensure_status(records):
            if not records:
                return records
                
            missing_records = [r for r in records if "alert_flow_status" not in r or r.get("alert_flow_status") is None]
            
            if not missing_records:
                return records
                
            alert_ids = [r.get("alert_id") for r in missing_records if r.get("alert_id") is not None]
            
            if not alert_ids:
                for r in missing_records:
                    r["alert_flow_status"] = None
                return records
                
            try:
                try:
                    clean_ids = [int(aid) for aid in alert_ids]
                except (ValueError, TypeError):
                    clean_ids = alert_ids
                    
                ids_str = ",".join(str(aid) for aid in clean_ids)
                q = f"""
                    SELECT alert_id, status 
                    FROM alert_escalation_flow 
                    WHERE alert_id IN ({ids_str})
                """
                rows = await database2.fetch_all(q)
                
                status_map = {}
                for row in rows:
                    try:
                        status_map[int(row["alert_id"])] = row["status"]
                    except (ValueError, TypeError):
                        status_map[str(row["alert_id"])] = row["status"]
                        
                for r in missing_records:
                    aid = r.get("alert_id")
                    status = None
                    try:
                        status = status_map.get(int(aid))
                    except (ValueError, TypeError):
                        status = status_map.get(str(aid))
                    r["alert_flow_status"] = status
                    
            except Exception as e:
                logger.error(f"Error in ensure_status: {e}")
                for r in missing_records:
                    r["alert_flow_status"] = None
                
            return records

        async def fetch_and_send_filtered_data(incident_id=None, filter_date=None):
            nonlocal current_filter
            
            if incident_id or filter_date:
                current_filter = {"incident_id": incident_id, "date": filter_date}
            else:
                current_filter = {}

            conditions = []
            params = {}
            limit_clause = "LIMIT 1000"

            if incident_id:
                conditions.append("c.incident_id = :incident_id")
                params["incident_id"] = str(incident_id)
                limit_clause = "LIMIT 5000"
                
                if filter_date:
                    start_dt = datetime.strptime(filter_date, "%Y-%m-%d")
                    end_dt = start_dt + timedelta(days=1)
                    conditions.append("c.created_date >= :start_date AND c.created_date < :end_date")
                    params["start_date"] = start_dt
                    params["end_date"] = end_dt
            else:
                if filter_date:
                    start_dt = datetime.strptime(filter_date, "%Y-%m-%d")
                    end_dt = start_dt + timedelta(days=1)
                    conditions.append("c.created_date >= :start_date AND c.created_date < :end_date")
                    params["start_date"] = start_dt
                    params["end_date"] = end_dt
                else:
                    conditions.append("c.inc_datetime >= CURRENT_DATE AND c.inc_datetime < CURRENT_DATE + INTERVAL '1 day'")

            where_clause = " AND ".join(conditions)

            query = f"""
                SELECT c.*, af.status AS alert_flow_status
                FROM central_alerts c
                LEFT JOIN LATERAL (
                    SELECT status
                    FROM alert_escalation_flow
                    WHERE alert_id = c.alert_id
                    LIMIT 1
                ) af ON TRUE
                WHERE {where_clause}
                ORDER BY c.inc_datetime DESC, c.alert_id DESC
                {limit_clause}
            """

            if filter_date or incident_id:
                rows = await database2.fetch_all(query, params)
            else:
                rows = await cached_query(query, params=params, ttl=3, fetch="all", db=database2)

            today_all = [serialize_row(r) for r in rows]
            today_all = await ensure_status(today_all)
            by_severity = group_by_severity(rows)

            await manager.safe_send(websocket, {
                "type": "ALL_ALERTS",
                "data": {
                    "today_all": today_all,
                    "by_severity": by_severity,
                    "counts": counts
                }
            })

        async def drain_loop():
            while True:
                payload = await queue.get()
                msg_type = payload.get("type")

                if msg_type == "ALL_ALERTS":
                    if current_filter:
                        await fetch_and_send_filtered_data(
                            incident_id=current_filter.get("incident_id"),
                            filter_date=current_filter.get("date")
                        )
                        continue

                    data = payload.get("data", {})
                    records = data.get("today_all", [])
                    records = records[:1000]
                    
                    data["today_all"] = await ensure_status(records)

                    if not await manager.safe_send(websocket, payload):
                        break

        async def client_listener():
            while True:
                msg = await websocket.receive_json()
                incident_id = msg.get("incident_id")
                filter_date = msg.get("date")
                
                await fetch_and_send_filtered_data(incident_id=incident_id, filter_date=filter_date)

        sender = asyncio.create_task(drain_loop())
        receiver = asyncio.create_task(client_listener())

        done, pending = await asyncio.wait(
            [sender, receiver], return_when=asyncio.FIRST_COMPLETED
        )
        for t in pending:
            t.cancel()
        for t in done:
            if t.exception():
                if not isinstance(t.exception(), WebSocketDisconnect):
                    logger.exception(f"central_alerts WS task FAILED: {t.exception()}")

    except WebSocketDisconnect:
        print("❌ WebSocket client disconnected")
    except Exception as e:
        print(f"❌ WebSocket Error: {e}")
    finally:
        manager.disconnect(websocket)


@app.put("/api/escalate/{alert_id}")
async def escalate_alert(alert_id: int, payload: EscalateRequest):
    alert = await database2.fetch_one(
        """
        SELECT alert_id, escalate_status
        FROM central_alerts
        WHERE alert_id = :alert_id
        """,
        {"alert_id": alert_id}
    )

    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    await database2.execute(
        """
        UPDATE central_alerts
        SET escalate_status = 2,
            escalated_deny_remark = :remark,
            updated_date = NOW(),
            escalated_date = NOW(),
            escalated_by = :escalated_by
        WHERE alert_id = :alert_id
        """,
        {
            "alert_id": alert_id,
            "remark": payload.remark,
            "escalated_by": payload.escalated_by
        }
    )

    return {
        "status": "success",
        "message": "Alert escalated successfully",
        "alert_id": alert_id,
        "escalate_status": 2,
        "remark": payload.remark,
        "updated_date": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/dashboard")
async def dashboard_alerts_overview(
    range: Optional[str] = Query("today", enum=["today", "month", "all"])
):
    date_filter = get_date_filter(range)
    if range == "today":
        denial_date_filter = "DATE(added_date) = CURRENT_DATE"
    elif range == "month":
        denial_date_filter = "DATE_TRUNC('month', added_date) = DATE_TRUNC('month', CURRENT_DATE)"
    else:
        denial_date_filter = "1=1"
 
    total_alerts_sql = f"""
    SELECT
        COUNT(*) as total,
        COUNT(*) FILTER (WHERE system_type='108') as system_108,
        COUNT(*) FILTER (WHERE system_type='102') as system_102
    FROM public.central_alerts
    WHERE is_deleted = false
    AND {date_filter}
    """
    total_alerts = await database2.fetch_one(total_alerts_sql)
    total_alerts = dict(total_alerts) if total_alerts else {"total": 0, "system_108": 0, "system_102": 0}
 
    escalated_sql = f"""
    SELECT
        COUNT(*) as total,
        COUNT(*) FILTER (WHERE system_type='108') as system_108,
        COUNT(*) FILTER (WHERE system_type='102') as system_102
    FROM public.central_alerts
    WHERE is_deleted = false
    AND escalate_status = '2'
    AND {date_filter}
    """
    escalated_alerts = await database2.fetch_one(escalated_sql)
    escalated_alerts = dict(escalated_alerts) if escalated_alerts else {"total": 0, "system_108": 0, "system_102": 0}
 
    severity_sql = f"""
    SELECT
        severity,
        COUNT(*) FILTER (WHERE system_type='108') as system_108,
        COUNT(*) FILTER (WHERE system_type='102') as system_102
    FROM public.central_alerts
    WHERE is_deleted = false
    AND {date_filter}
    GROUP BY severity
    ORDER BY severity
    """
    severity_rows = await database2.fetch_all(severity_sql)
 
    severity_data = [
        {
            "severity": row["severity"],
            "system_108": row["system_108"],
            "system_102": row["system_102"]
        }
        for row in severity_rows
    ]
 
    denial_total_sql = f"""
    SELECT COUNT(DISTINCT call_id) as total
    FROM public.denial_escalation_master
    WHERE (is_deleted = FALSE OR is_deleted IS NULL)
    AND {denial_date_filter}
    """
    denial_total = await database2.fetch_one(denial_total_sql)
    denial_count = denial_total["total"] or 0 if denial_total else 0
 
    denial_escalated_sql = f"""
    SELECT COUNT(DISTINCT call_id) as total
    FROM public.denial_escalation_master
    WHERE (is_deleted = FALSE OR is_deleted IS NULL)
    AND escalate_status = '2'
    AND {denial_date_filter}
    """
    denial_escalated = await database2.fetch_one(denial_escalated_sql)
    denial_escalated_count = denial_escalated["total"] or 0 if denial_escalated else 0
 
    final_total = {
        "total": total_alerts["total"] + denial_count,
        "system_108": total_alerts["system_108"] + denial_count,
        "system_102": total_alerts["system_102"]
    }
 
    final_escalated = {
        "total": escalated_alerts["total"] + denial_escalated_count,
        "system_108": escalated_alerts["system_108"] + denial_escalated_count,
        "system_102": escalated_alerts["system_102"]
    }
 
    return {
        "total_alerts": final_total,
        "escalated_alerts": final_escalated,
        "severity_timeline": severity_data
    }
####################################################################################################

# CENTRAL + DENIAL CLIENT REPORT (Excel)   GET /api/dashboard/download-client-report

##########################################################################################
def _cr_clean_ids(raw_val):
    """'"MPES-4250","MPES-4253"' / 'MPES-4250, MPES-4253' / '["A","B"]'  ->  ['MPES-4250', 'MPES-4253']"""
    if raw_val is None:
        return []
    s = str(raw_val)
    if s.strip().lower() in ("", "nan", "none", "nat"):
        return []
    out = []
    for x in re.split(r"[,;]", s):
        x = x.strip().strip("[]\"' ").strip()
        if x:
            out.append(x)
    return out


def _cr_names(raw_val, id_to_name):
    """Comma-separated IDs -> comma-separated names (naam na mile to ID hi dikhega)."""
    ids = _cr_clean_ids(raw_val)
    if not ids:
        return ""
    return ", ".join(id_to_name.get(i, i) for i in ids)


async def _cr_fetch_names(all_ids):
    """ems_colleague (MySQL) se clg_ref_id -> full name."""
    id_to_name = {}
    ids = sorted({i for i in all_ids if i})
    if not ids:
        return id_to_name
    try:
        for i in range(0, len(ids), 400):
            part = ids[i:i + 400]
            ph = ", ".join(f":id{j}" for j in range(len(part)))
            params = {f"id{j}": part[j] for j in range(len(part))}
            mysql_rows = await database.fetch_all(
                f"""
                SELECT clg_ref_id,
                       CONCAT_WS(' ', clg_first_name, clg_mid_name, clg_last_name) AS full_name
                FROM ems_colleague
                WHERE clg_ref_id IN ({ph})
                """,
                params,
            )
            for mr in mysql_rows:
                name = " ".join(str(mr["full_name"] or "").split())     # double space hata do
                if name:
                    id_to_name[str(mr["clg_ref_id"]).strip()] = name
    except Exception as e:
        logger.error(f"Failed to fetch action_by names from MySQL: {e}")
    return id_to_name


def _cr_closed_info(raw):
    """Redis esc_closed:<id> ka JSON (action_by, action_by_role, action_by_level, action_remark, action_taken_at)."""
    if raw is None:
        return None
    try:
        val = raw if isinstance(raw, str) else raw.decode()
        d = json.loads(val)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _cr_action_role(info):
    """Jisne action liya uska role: DM / ZM / OM / SH / COO / CBO."""
    if not info:
        return None
    lvl = to_int(info.get("action_by_level"))
    if lvl and lvl in ROLE_NAMES:
        return ROLE_NAMES[lvl]
    return info.get("action_by_role") or None


def _cr_fmt_dt(v):
    """datetime / string -> 'dd-mm-YYYY HH:MM' (khali ho to None)."""
    if v is None:
        return None
    try:
        if isinstance(v, str):
            if not v.strip():
                return None
            v = datetime.fromisoformat(v.strip().replace("Z", ""))
        return v.strftime("%d-%m-%Y %H:%M")
    except Exception:
        return str(v)


def _cr_utc_iso_to_ist(s):
    """Redis ka action_taken_at UTC me hota hai -> IST datetime."""
    try:
        return datetime.fromisoformat(str(s).replace("Z", "")) + timedelta(hours=5, minutes=30)
    except Exception:
        return None


async def _cr_enrich(records, id_field, created_field, is_denial):
    """
    records (list of dict) me ye add karta hai:
      _status ("Closed"/"In Progress"), _current_level,
      escalated_by / escalated_date / escalated_deny_remark (khali ho to Redis ke action detail se)
    """
    ids = sorted({str(r[id_field]) for r in records if r.get(id_field) is not None})
    levels_raw, closed_raw = {}, {}
    if ids:
        try:
            CH = 5000      # ek saath lakhon keys ki jagah chhote chunks
            chunks = [ids[i:i + CH] for i in range(0, len(ids), CH)]
            lv_parts = await asyncio.gather(*[redis_client.mget([f"{ESC_LEVEL_REDIS_PREFIX}{i}" for i in c]) for c in chunks])
            cl_parts = await asyncio.gather(*[redis_client.mget([f"{ESC_CLOSED_PREFIX}{i}" for i in c]) for c in chunks])
            for c, lv, cl in zip(chunks, lv_parts, cl_parts):
                levels_raw.update(zip(c, lv))
                closed_raw.update(zip(c, cl))
        except Exception as e:
            logger.error(f"Redis fetch failed for {'Denial' if is_denial else 'Incident'} roles: {e}")

    for r in records:
        rid = str(r[id_field]) if r.get(id_field) is not None else None
        info_raw = closed_raw.get(rid)
        info = _cr_closed_info(info_raw)
        esc_stat = str(r.get("escalate_status"))
        closed = (info_raw is not None) or esc_stat in ("2", "3")

        if closed:
            r["_status"] = "Closed"
            r["_current_level"] = _cr_action_role(info) or "N/A"
        else:
            r["_status"] = "In Progress"
            level = to_int(levels_raw.get(rid))
            if level is None:
                elapsed = elapsed_minutes_since(r.get(created_field))
                level = get_level_for_elapsed_minutes(elapsed)
                if is_denial and level < 2:
                    level = 2
                level = min(level, 7)
            default_role = "District Manager (DM)" if is_denial else "MDT Device"
            role = LEVEL_INFO_CENTRAL.get(level, {}).get("role", default_role)
            r["_current_level"] = "MDT Device" if role == "MDT" else role

        # ---- Action By / Date / Remark (DB me na ho to Redis ke action detail se) ----
        if is_denial and not r.get("escalated_deny_remark"):
            r["escalated_deny_remark"] = r.get("remark")
        if info:
            if not r.get("escalated_by") and info.get("action_by"):
                r["escalated_by"] = info.get("action_by")
            if not r.get("escalated_date") and info.get("action_taken_at"):
                r["escalated_date"] = _cr_utc_iso_to_ist(info.get("action_taken_at"))
            if not r.get("escalated_deny_remark") and info.get("action_remark"):
                r["escalated_deny_remark"] = info.get("action_remark")
        r["escalated_date"] = _cr_fmt_dt(r.get("escalated_date"))


def _cr_write_sheet(wb, title, df):
    """openpyxl write_only mode: lakhon rows par bhi tez (header style, freeze, filter, width same)."""
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import PatternFill, Font, Alignment
    from openpyxl.utils import get_column_letter
    ws = wb.create_sheet(title)
    cols = [str(c) for c in df.columns]
    sample = df.head(3000)
    for idx, c in enumerate(cols, 1):
        mx = len(c)
        for v in sample.iloc[:, idx - 1]:
            if v is not None and v == v:
                mx = max(mx, len(str(v)))
        ws.column_dimensions[get_column_letter(idx)].width = min(mx + 3, 60)
    ws.freeze_panes = "A2"
    fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    font = Font(color="FFFFFF", bold=True)
    hdr = []
    for c in cols:
        cell = WriteOnlyCell(ws, value=c)
        cell.fill, cell.font = fill, font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        hdr.append(cell)
    ws.append(hdr)
    obj = df.astype(object).where(df.notna(), None)
    for row in obj.itertuples(index=False, name=None):
        ws.append(row)
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(df) + 1}"


@app.get("/api/dashboard/download-client-report")
async def download_client_report(
    range_type: str = Query("today", enum=["today", "month", "all", "last_1_hr"])
):
    # 1. Central Alerts ke liye date filter
    if range_type == "last_1_hr":
        date_filter = "created_date >= NOW() - INTERVAL '1 hour'"
    else:
        date_filter = get_date_filter(range_type)

    # 2. Denial Alerts ke liye alag date filter
    if range_type == "today":
        denial_date_filter = "DATE(added_date) = CURRENT_DATE"
    elif range_type == "month":
        denial_date_filter = "DATE_TRUNC('month', added_date) = DATE_TRUNC('month', CURRENT_DATE)"
    elif range_type == "last_1_hr":
        denial_date_filter = "added_date >= NOW() - INTERVAL '1 hour'"
    else:
        denial_date_filter = "1=1"

    full_sql = f"""
    SELECT *,
           CASE
               WHEN alert_type = 'AT_SCENE_DELAY' THEN rd.at_scene
               WHEN alert_type = 'START_DELAY' THEN rd.start_from_base_loc
               WHEN alert_type = 'ACK_DELAY' THEN rd.acknowledge
               WHEN alert_type = 'BACK_TO_BASE_DELAY' THEN rd.back_to_base_loc
               ELSE NULL
           END AS alert_closed_datetime
    FROM public.central_alerts
    LEFT JOIN public.rtm_dashboard rd ON central_alerts.incident_id = rd.inc_ref_id
    WHERE is_deleted = false
    AND {date_filter}
    ORDER BY created_date DESC
    """
    rows = await database2.fetch_all(full_sql)

    # SELECT * : denial table me jo escalated_by / escalated_date wagairah columns hon wo mil jayein
    denial_sql = f"""
    SELECT *
    FROM public.denial_escalation_master
    WHERE (is_deleted = FALSE OR is_deleted IS NULL)
    AND {denial_date_filter}
    ORDER BY added_date DESC
    """
    denial_rows = await database2.fetch_all(denial_sql)

    summary_sql = f"""
    SELECT
        COUNT(*) as total_alerts,
        COUNT(*) FILTER (WHERE escalate_status='2') as escalated_alerts
    FROM public.central_alerts
    WHERE is_deleted = false
    AND {date_filter}
    """
    summary_row = await database2.fetch_one(summary_sql)
    summary_data = dict(summary_row) if summary_row else {"total_alerts": 0, "escalated_alerts": 0}

    denial_summary_sql = f"""
    SELECT
        COUNT(DISTINCT call_id) as denial_total,
        COUNT(DISTINCT call_id) FILTER (WHERE escalate_status='2') as denial_escalated
    FROM public.denial_escalation_master
    WHERE (is_deleted = FALSE OR is_deleted IS NULL)
    AND {denial_date_filter}
    """
    denial_summary_row = await database2.fetch_one(denial_summary_sql)
    denial_summary_data = dict(denial_summary_row) if denial_summary_row else {"denial_total": 0, "denial_escalated": 0}

    final_summary = {
        "Total Incident Alerts": summary_data.get("total_alerts", 0),
        "Total Call Denial Alerts (Distinct Call ID)": denial_summary_data.get("denial_total", 0),
        "Grand Total (Incident + Denial)": summary_data.get("total_alerts", 0) + denial_summary_data.get("denial_total", 0),
        "Escalated Incident Alerts": summary_data.get("escalated_alerts", 0),
        "Escalated Call Denial Alerts": denial_summary_data.get("denial_escalated", 0),
    }
    df_summary = pd.DataFrame([final_summary])

    # Ensure Redis is initialized
    await init_redis()

    # ==========================================
    # Status + Current level + Action details (Incident + Denial)
    # ==========================================
    rows_d = [dict(r) for r in rows]
    denial_d = [dict(r) for r in denial_rows]

    await _cr_enrich(rows_d, "alert_id", "created_date", is_denial=False)
    await _cr_enrich(denial_d, "call_id", "added_date", is_denial=True)

    # ---- Action By: ID -> naam (ems_colleague) ----
    all_ids = set()
    for rec in rows_d + denial_d:
        all_ids.update(_cr_clean_ids(rec.get("escalated_by")))
    id_to_name = await _cr_fetch_names(all_ids)
    for rec in rows_d + denial_d:
        rec["escalated_by"] = _cr_names(rec.get("escalated_by"), id_to_name) or None

    def generate_excel_sync():
        df = pd.DataFrame(rows_d) if rows_d else pd.DataFrame()
        if not df.empty:
            df.insert(0, "Sr No", list(range(1, len(df) + 1)))

            df["Current Escalation Level"] = df["_current_level"]
            df["Escalation Status"] = df["_status"]          # Closed / In Progress
            df.drop(columns=["_current_level", "_status"], inplace=True)

            if "escalate_status" in df.columns:
                df.drop(columns=["escalate_status"], inplace=True)

            if "is_deleted" in df.columns:
                df.drop(columns=["is_deleted"], inplace=True)

            if "alert_closed_datetime" in df.columns:
                df["alert_closed_datetime"] = pd.to_datetime(df["alert_closed_datetime"], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")

            # escalated_date pehle hi format ho chuka hai (_cr_fmt_dt)
            date_cols = ["created_date", "updated_date", "cancel_date"]
            for col in date_cols:
                if col in df.columns:
                    df[col] = pd.to_datetime(df[col], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")

            rtm_time_cols = ["acknowledge", "start_from_base_loc", "at_scene", "patient_handover", "back_to_base_loc"]
            for col in rtm_time_cols:
                if col in df.columns:
                    df[col] = pd.to_datetime(df[col], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")

            rename_map = {
                "severity": "Severity",
                "created_date": "Alert Generated Date",
                "updated_date": "Updated Date & Time",
                "division": "Division",
                "district": "District",
                "inc_latitude": "Incidence Latitude",
                "inc_longitude": "Incidence Longitude",
                "amb_lat": "Ambulance Lattitude",
                "amb_long": "Ambulance Longitude",
                "paramedic_name": "EMT Name",
                "paramedic_mobile": "EMT Mobile",
                "inc_datetime": "Incidence Datetime",
                "alert_type": "Alert Type",
                "incident_id": "Incident Id",
                "ambulance_no": "Ambulance Number",
                "remark": "Remark",
                "escalated_deny_remark": "Action/Deny Remark",
                "pilot_name": "Pilot Name",
                "pilot_mobile": "Pilot Mobile",
                "escalated_date": "Action Date",
                "cancel_date": "Cancel Date",
                "escalated_by": "Action By",
                "cancel_by": "Cancel By",
                "system_type": "System Type",
                "alert_id": "Alert ID",
                "Sr No": "Sr No",
                "alert_closed_datetime": "Alert Closed Datetime",
                "acknowledge": "Acknowledge Time",
                "start_from_base_loc": "Start From Base Time",
                "at_scene": "At Scene Time",
                "patient_handover": "Patient Handover Time",
                "back_to_base_loc": "Back To Base Time",
            }
            df.rename(columns=rename_map, inplace=True)

            column_order = [
                "Sr No", "Alert ID", "Alert Type", "System Type", "Severity",
                "Incident Id", "Incidence Datetime", "Division", "District",
                "Incidence Latitude", "Incidence Longitude", "Ambulance Number",
                "Ambulance Lattitude", "Ambulance Longitude", "Pilot Name",
                "Pilot Mobile", "EMT Name", "EMT Mobile",
                "Alert Generated Date",
                "Alert Closed Datetime",
                "Acknowledge Time",
                "Start From Base Time",
                "At Scene Time",
                "Patient Handover Time",
                "Back To Base Time",
                "Updated Date & Time",
                "Current Escalation Level",
                "Escalation Status",
                "Action Date", "Action By",
                "Action/Deny Remark", "Cancel Date", "Cancel By", "Remark",
            ]

            existing_ordered_cols = [c for c in column_order if c in df.columns]
            df = df[existing_ordered_cols]
        else:
            df = pd.DataFrame([{"Message": "No Incident Alert Data Found"}])

        df_denial = pd.DataFrame(denial_d) if denial_d else pd.DataFrame()
        if not df_denial.empty:
            df_denial.insert(0, "Sr No", list(range(1, len(df_denial) + 1)))

            df_denial["Current Escalation Level"] = df_denial["_current_level"]
            df_denial["Escalation Status"] = df_denial["_status"]      # Closed / In Progress
            df_denial.drop(columns=["_current_level", "_status"], inplace=True)

            if "escalate_status" in df_denial.columns:
                df_denial.drop(columns=["escalate_status"], inplace=True)

            if "added_date" in df_denial.columns:
                df_denial["Added Date & Time"] = pd.to_datetime(df_denial["added_date"], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")
                df_denial.drop(columns=["added_date"], inplace=True)
            if "mysql_id" in df_denial.columns:
                df_denial.drop(columns=["mysql_id"], inplace=True)

            denial_rename_map = {
                "Sr No": "Sr No",
                "id": "Denial ID",
                "call_id": "Call ID",
                "amb_no": "Ambulance Number",
                "amb_default_mobile": "Ambulance Mobile",
                "caller_no": "Caller No",
                "hp_name": "Hospital Name",
                "challenge_val": "Challenge",
                "meaning": "Denial Reason",
                "denial_remark": "Denial Remark",
                "dst_name": "District",
                "alert_type": "Alert Type",
                "added_by": "Added By",
                "Added Date & Time": "Added Date & Time",
                "escalated_date": "Action Date",
                "escalated_by": "Action By",
                "escalated_deny_remark": "Action/Deny Remark",
            }
            df_denial.rename(columns=denial_rename_map, inplace=True)

            denial_column_order = [
                "Sr No", "Denial ID", "Call ID", "Ambulance Number", "Ambulance Mobile",
                "Caller No", "Hospital Name", "Challenge", "Denial Reason",
                "Denial Remark", "District", "Alert Type", "Added By",
                "Added Date & Time",
                "Current Escalation Level",
                "Escalation Status",
                "Action Date", "Action By",
                "Action/Deny Remark",
            ]
            denial_ordered_cols = [c for c in denial_column_order if c in df_denial.columns]
            df_denial = df_denial[denial_ordered_cols]
        else:
            df_denial = pd.DataFrame([{"Message": "No Call Denial Data Found"}])

        from openpyxl import Workbook
        wb = Workbook(write_only=True)
        _cr_write_sheet(wb, "Incident Alerts", df)
        _cr_write_sheet(wb, "Call Denial Alerts", df_denial)
        _cr_write_sheet(wb, "Summary", df_summary)
        output = io.BytesIO()
        wb.save(output)
        return output.getvalue()

    excel_bytes = await asyncio.to_thread(generate_excel_sync)
    range_label = {"today": "Today", "month": "This_Month", "all": "Till_Date", "last_1_hr": "Last_1_Hr"}.get(range_type, range_type)
    file_name = f"Client_Report_{range_label}_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
    return StreamingResponse(
        io.BytesIO(excel_bytes),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={file_name}"}
    )

# @app.get("/api/dashboard/download-client-report")
# async def download_client_report(
#     range_type: str = Query("today", enum=["today", "month", "all", "last_1_hr"])
# ):
#     # 1. Central Alerts ke liye date filter
#     if range_type == "last_1_hr":
#         date_filter = "created_date >= NOW() - INTERVAL '1 hour'"
#     else:
#         date_filter = get_date_filter(range_type)

#     # 2. Denial Alerts ke liye alag date filter
#     if range_type == "today":
#         denial_date_filter = "DATE(added_date) = CURRENT_DATE"
#     elif range_type == "month":
#         denial_date_filter = "DATE_TRUNC('month', added_date) = DATE_TRUNC('month', CURRENT_DATE)"
#     elif range_type == "last_1_hr":
#         denial_date_filter = "added_date >= NOW() - INTERVAL '1 hour'"
#     else:
#         denial_date_filter = "1=1"
        
#     full_sql = f"""
#     SELECT *,
#            CASE 
#                WHEN alert_type = 'AT_SCENE_DELAY' THEN rd.at_scene
#                WHEN alert_type = 'START_DELAY' THEN rd.start_from_base_loc
#                WHEN alert_type = 'ACK_DELAY' THEN rd.acknowledge
#                WHEN alert_type = 'BACK_TO_BASE_DELAY' THEN rd.back_to_base_loc
#                ELSE NULL
#            END AS alert_closed_datetime
#     FROM public.central_alerts
#     LEFT JOIN public.rtm_dashboard rd ON central_alerts.incident_id = rd.inc_ref_id
#     WHERE is_deleted = false
#     AND {date_filter}
#     ORDER BY created_date DESC
#     """
#     rows = await database2.fetch_all(full_sql)

#     denial_sql = f"""
#     SELECT id, mysql_id, call_id, amb_no, amb_default_mobile, caller_no,
#            hp_name, challenge_val, meaning, denial_remark, remark, dst_name,
#            alert_type, added_by, added_date, escalate_status
#     FROM public.denial_escalation_master
#     WHERE (is_deleted = FALSE OR is_deleted IS NULL)
#     AND {denial_date_filter}
#     ORDER BY added_date DESC
#     """
#     denial_rows = await database2.fetch_all(denial_sql)

#     summary_sql = f"""
#     SELECT
#         COUNT(*) as total_alerts,
#         COUNT(*) FILTER (WHERE escalate_status='2') as escalated_alerts,
#         COUNT(*) FILTER (WHERE system_type='108') as system_108
#     FROM public.central_alerts
#     WHERE is_deleted = false
#     AND {date_filter}
#     """
#     summary_row = await database2.fetch_one(summary_sql)
#     summary_data = dict(summary_row) if summary_row else {"total_alerts": 0, "escalated_alerts": 0, "system_108": 0}
    
#     denial_summary_sql = f"""
#     SELECT
#         COUNT(DISTINCT call_id) as denial_total,
#         COUNT(DISTINCT call_id) FILTER (WHERE escalate_status='2') as denial_escalated
#     FROM public.denial_escalation_master
#     WHERE (is_deleted = FALSE OR is_deleted IS NULL)
#     AND {denial_date_filter}
#     """
#     denial_summary_row = await database2.fetch_one(denial_summary_sql)
#     denial_summary_data = dict(denial_summary_row) if denial_summary_row else {"denial_total": 0, "denial_escalated": 0}
    
#     final_summary = {
#         "Total Incident Alerts": summary_data.get("total_alerts", 0),
#         "Total Call Denial Alerts (Distinct Call ID)": denial_summary_data.get("denial_total", 0),
#         "Grand Total (Incident + Denial)": summary_data.get("total_alerts", 0) + denial_summary_data.get("denial_total", 0),
#         "Escalated Incident Alerts": summary_data.get("escalated_alerts", 0),
#         "Escalated Call Denial Alerts": denial_summary_data.get("denial_escalated", 0),
#         "Total System 108 (Incident + Denial)": summary_data.get("system_108", 0) + denial_summary_data.get("denial_total", 0)
#     }
#     df_summary = pd.DataFrame([final_summary])

#     # Ensure Redis is initialized
#     await init_redis()

#     # ==========================================
#     # 🚀 FETCH CURRENT ESCALATION LEVELS (FIXED r.keys() BUG)
#     # ==========================================
#     # 1. For Incident Alerts
#     inc_ids = [str(r["alert_id"]) for r in rows if "alert_id" in r.keys() and r["alert_id"] is not None]
#     inc_current_roles = {}
#     if inc_ids:
#         try:
#             inc_level_keys = [f"{ESC_LEVEL_REDIS_PREFIX}{id}" for id in inc_ids]
#             inc_closed_keys = [f"{ESC_CLOSED_PREFIX}{id}" for id in inc_ids]
            
#             inc_levels_raw, inc_closed_raw = await asyncio.gather(
#                 redis_client.mget(inc_level_keys),
#                 redis_client.mget(inc_closed_keys)
#             )
            
#             for i, inc_id in enumerate(inc_ids):
#                 row_dict = dict(rows[i])
#                 esc_stat = str(row_dict.get("escalate_status"))
#                 is_closed = (inc_closed_raw[i] is not None) or (esc_stat == '2')
                
#                 if is_closed:
#                     inc_current_roles[inc_id] = "Closed (Action Taken)"
#                 else:
#                     level = to_int(inc_levels_raw[i])
#                     if level is None:
#                         elapsed = elapsed_minutes_since(row_dict.get("created_date"))
#                         level = min(get_level_for_elapsed_minutes(elapsed), 7)
                    
#                     role = LEVEL_INFO_CENTRAL.get(level, {}).get("role", "MDT Device")
#                     if role == "MDT":
#                         role = "MDT Device"
#                     inc_current_roles[inc_id] = role
#         except Exception as e:
#             logger.error(f"Redis fetch failed for Incident roles: {e}")

#     # 2. For Denial Alerts
#     den_ids = [str(r["call_id"]) for r in denial_rows if "call_id" in r.keys() and r["call_id"] is not None]
#     den_current_roles = {}
#     if den_ids:
#         try:
#             den_level_keys = [f"{ESC_LEVEL_REDIS_PREFIX}{id}" for id in den_ids]
#             den_closed_keys = [f"{ESC_CLOSED_PREFIX}{id}" for id in den_ids]
            
#             den_levels_raw, den_closed_raw = await asyncio.gather(
#                 redis_client.mget(den_level_keys),
#                 redis_client.mget(den_closed_keys)
#             )
            
#             for i, den_id in enumerate(den_ids):
#                 row_dict = dict(denial_rows[i])
#                 esc_stat = str(row_dict.get("escalate_status"))
#                 is_closed = (den_closed_raw[i] is not None) or (esc_stat == '2')
                
#                 if is_closed:
#                     den_current_roles[den_id] = "Closed (Action Taken)"
#                 else:
#                     level = to_int(den_levels_raw[i])
#                     if level is None:
#                         elapsed = elapsed_minutes_since(row_dict.get("added_date"))
#                         level = get_level_for_elapsed_minutes(elapsed)
#                         if level < 2: level = 2
#                         level = min(level, 7)
                    
#                     role = LEVEL_INFO_CENTRAL.get(level, {}).get("role", "District Manager (DM)")
#                     if role == "MDT":
#                         role = "MDT Device"
#                     den_current_roles[den_id] = role
#         except Exception as e:
#             logger.error(f"Redis fetch failed for Denial roles: {e}")


#     def generate_excel_sync():
#         df = pd.DataFrame([dict(r) for r in rows]) if rows else pd.DataFrame()
#         if not df.empty:
#             df.insert(0, "Sr No", list(range(1, len(df) + 1)))
            
#             # Map the fetched roles directly into the DataFrame
#             df["Current Escalation Level"] = df["alert_id"].astype(str).map(inc_current_roles).fillna("Pending")
            
#             # 📌 Purana wala Escalation Status add kiya (Open, In Progress, Escalated, Closed)
#             escalation_map = {
#                 "0": "Open",
#                 "1": "In Progress",
#                 "2": "Escalated",
#                 "3": "Closed"
#             }
#             if "escalate_status" in df.columns:
#                 df["Escalation Status"] = df["escalate_status"].astype(str).map(escalation_map)
#                 df.drop(columns=["escalate_status"], inplace=True)
                
#             if "is_deleted" in df.columns:
#                 df.drop(columns=["is_deleted"], inplace=True)
                
#             if "alert_closed_datetime" in df.columns:
#                 df["alert_closed_datetime"] = pd.to_datetime(df["alert_closed_datetime"], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")
 
#             date_cols = ["created_date", "updated_date", "cancel_date", "escalated_date"]
#             for col in date_cols:
#                 if col in df.columns:
#                     df[col] = pd.to_datetime(df[col], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")
                    
#             rtm_time_cols = ["acknowledge", "start_from_base_loc", "at_scene", "patient_handover", "back_to_base_loc"]
#             for col in rtm_time_cols:
#                 if col in df.columns:
#                     df[col] = pd.to_datetime(df[col], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")
 
#             rename_map = {
#                 "severity": "Severity",
#                 "created_date": "Alert Generated Date",          
#                 "updated_date": "Updated Date & Time",
#                 "division": "Division",
#                 "district": "District",
#                 "inc_latitude": "Incidence Latitude",
#                 "inc_longitude": "Incidence Longitude",
#                 "amb_lat": "Ambulance Lattitude",
#                 "amb_long": "Ambulance Longitude",
#                 "paramedic_name": "EMT Name",
#                 "paramedic_mobile": "EMT Mobile",
#                 "inc_datetime": "Incidence Datetime",
#                 "alert_type": "Alert Type",
#                 "incident_id": "Incident Id",
#                 "ambulance_no": "Ambulance Number",
#                 "remark": "Remark",
#                 "escalated_deny_remark": "Escalated/Deny Remark",
#                 "pilot_name": "Pilot Name",
#                 "pilot_mobile": "Pilot Mobile",
#                 "escalated_date": "Escalated Date",
#                 "cancel_date": "Cancel Date",
#                 "escalated_by": "Escalated By",
#                 "cancel_by": "Cancel By",
#                 "system_type": "System Type",
#                 "alert_id": "Alert ID",
#                 "Sr No": "Sr No",
#                 "alert_closed_datetime": "Alert Closed Datetime", 
#                 "acknowledge": "Acknowledge Time",
#                 "start_from_base_loc": "Start From Base Time",
#                 "at_scene": "At Scene Time",
#                 "patient_handover": "Patient Handover Time",
#                 "back_to_base_loc": "Back To Base Time",
#             }
#             df.rename(columns=rename_map, inplace=True)
            
#             column_order = [
#                 "Sr No", "Alert ID", "Alert Type", "System Type", "Severity",
#                 "Incident Id", "Incidence Datetime", "Division", "District",
#                 "Incidence Latitude", "Incidence Longitude", "Ambulance Number",
#                 "Ambulance Lattitude", "Ambulance Longitude", "Pilot Name",
#                 "Pilot Mobile", "EMT Name", "EMT Mobile",
#                 "Alert Generated Date",          
#                 "Alert Closed Datetime", 
#                 "Acknowledge Time", 
#                 "Start From Base Time", 
#                 "At Scene Time", 
#                 "Patient Handover Time", 
#                 "Back To Base Time",
#                 "Updated Date & Time",
#                 "Current Escalation Level", 
#                 "Escalation Status",  # 👈 Yahan add kiya Incident sheet me
#                 "Escalated Date", "Escalated By",
#                 "Escalated/Deny Remark", "Cancel Date", "Cancel By", "Remark",
#             ]
            
#             existing_ordered_cols = [c for c in column_order if c in df.columns]
#             df = df[existing_ordered_cols]
#         else:
#             df = pd.DataFrame([{"Message": "No Incident Alert Data Found"}])
            
#         df_denial = pd.DataFrame([dict(r) for r in denial_rows]) if denial_rows else pd.DataFrame()
#         if not df_denial.empty:
#             df_denial.insert(0, "Sr No", list(range(1, len(df_denial) + 1)))
            
#             # Map the fetched roles directly into the DataFrame
#             df_denial["Current Escalation Level"] = df_denial["call_id"].astype(str).map(den_current_roles).fillna("Pending")
            
#             # 📌 Purana wala Escalation Status add kiya Denial sheet me
#             denial_escalation_map = {
#                 "0": "Open",
#                 "1": "In Progress",
#                 "2": "Escalated",
#                 "3": "Closed"
#             }
#             if "escalate_status" in df_denial.columns:
#                 df_denial["Escalation Status"] = df_denial["escalate_status"].astype(str).map(denial_escalation_map)
#                 df_denial.drop(columns=["escalate_status"], inplace=True)
                
#             if "added_date" in df_denial.columns:
#                 df_denial["Added Date & Time"] = pd.to_datetime(df_denial["added_date"], errors="coerce").dt.strftime("%d-%m-%Y %H:%M")
#                 df_denial.drop(columns=["added_date"], inplace=True)
#             if "mysql_id" in df_denial.columns:
#                 df_denial.drop(columns=["mysql_id"], inplace=True)
                
#             denial_rename_map = {
#                 "Sr No": "Sr No",
#                 "id": "Denial ID",
#                 "call_id": "Call ID",
#                 "amb_no": "Ambulance Number",
#                 "amb_default_mobile": "Ambulance Mobile",
#                 "caller_no": "Caller No",
#                 "hp_name": "Hospital Name",
#                 "challenge_val": "Challenge",
#                 "meaning": "Denial Reason",
#                 "denial_remark": "Denial Remark",
#                 "remark": "Action Remark",                        
#                 "dst_name": "District",
#                 "alert_type": "Alert Type",
#                 "added_by": "Added By",
#                 "Added Date & Time": "Added Date & Time",
#             }
#             df_denial.rename(columns=denial_rename_map, inplace=True)
            
#             denial_column_order = [
#                 "Sr No", "Denial ID", "Call ID", "Ambulance Number", "Ambulance Mobile",
#                 "Caller No", "Hospital Name", "Challenge", "Denial Reason",
#                 "Denial Remark", "District", "Alert Type", "Added By",
#                 "Added Date & Time", 
#                 "Current Escalation Level", 
#                 "Escalation Status",  # 👈 Yahan add kiya Denial sheet me
#                 "Action Remark",
#             ]
#             denial_ordered_cols = [c for c in denial_column_order if c in df_denial.columns]
#             df_denial = df_denial[denial_ordered_cols]
#         else:
#             df_denial = pd.DataFrame([{"Message": "No Call Denial Data Found"}])
            
#         output = io.BytesIO()
#         with pd.ExcelWriter(output, engine="openpyxl") as writer:
#             df.to_excel(writer, sheet_name="Incident Alerts", index=False)
#             df_denial.to_excel(writer, sheet_name="Call Denial Alerts", index=False)
#             df_summary.to_excel(writer, sheet_name="Summary", index=False)
#             workbook = writer.book
#             format_worksheet(workbook["Incident Alerts"])
#             format_worksheet(workbook["Call Denial Alerts"])
#             format_worksheet(workbook["Summary"])
#         return output.getvalue()
 
#     excel_bytes = await asyncio.to_thread(generate_excel_sync)
#     file_name = f"Central_Alerts_Client_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
#     return StreamingResponse(
#         io.BytesIO(excel_bytes),
#         media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
#         headers={"Content-Disposition": f"attachment; filename={file_name}"}
#     )
##################################################################################################
@app.put("/api/severity")
async def update_severity(data: SeverityUpdate):
    await database2.execute(
        """
        UPDATE central_alerts
        SET severity = :severity,
            updated_date = NOW()
        WHERE alert_id = :alert_id
        """,
        {"severity": data.severity, "alert_id": data.alert_id}
    )
    return {"message": "updated"}


@app.put("/api/cancel")
async def cancel_alert(data: CancelUpdate):
    await database2.execute(
        """
        UPDATE central_alerts
        SET escalated_deny_remark = :remark,
            escalate_status = '3',
            updated_date = CURRENT_TIMESTAMP,
            cancel_date = CURRENT_TIMESTAMP,
            cancel_by = :cancel_by
        WHERE alert_id = :alert_id
        """,
        {
            "remark": data.remark,
            "alert_id": data.alert_id,
            "cancel_by": data.cancel_by
        }
    )
    return {"message": "Alert cancelled successfully"}


@app.websocket("/ws/top-ambulances")
async def ws_top_ambulances(websocket: WebSocket):
    await websocket.accept()
    logger.info("Top Ambulances WebSocket connected")

    month = datetime.now().month
    lock = asyncio.Lock()
    last_payload = None

    async def fetch_and_send(force=False):
        nonlocal last_payload
        async with lock:
            query = """
                SELECT
                    ambulance_no,
                    CAST(SUM(total_alerts) AS BIGINT)        AS total_alerts,
                    CAST(SUM(start_delay) AS BIGINT)         AS start_delay_count,
                    CAST(SUM(at_scene_delay) AS BIGINT)      AS at_scene_delay_count,
                    CAST(SUM(ack_delay) AS BIGINT)           AS ack_delay_count,
                    CAST(SUM(mdt_not_logged_in) AS BIGINT)   AS mdt_not_logged_in_count,
                    CAST(SUM(back_to_base_delay) AS BIGINT)  AS back_to_base_delay_count
                FROM alerts_performance_monthly
                WHERE month = :month
                  AND ambulance_no IS NOT NULL
                GROUP BY ambulance_no
                ORDER BY total_alerts DESC
                LIMIT 50;
            """
            rows = await cached_query(
                query,
                params={"month": month},
                ttl=3,
                fetch="all",
                db=database2
            ) or []

            payload = {
                "month": month,
                "month_name": calendar.month_name[month],
                "top_ambulances": rows
            }

            if force or payload != last_payload:
                await websocket.send_json(payload)
                last_payload = payload

    async def listen_filters():
        nonlocal month
        while True:
            data = await websocket.receive_json()
            if "month" in data:
                m = int(data["month"])
                if 1 <= m <= 12 and m != month:
                    month = m
                    await fetch_and_send(force=True)

    async def auto_refresh():
        while True:
            await asyncio.sleep(3)
            await fetch_and_send()

    try:
        await fetch_and_send(force=True)
        await asyncio.gather(listen_filters(), auto_refresh())

    except WebSocketDisconnect:
        logger.info("Top Ambulances WebSocket disconnected")
    except Exception as e:
        logger.error(f"Top Ambulances WS error: {e}")
        await websocket.close()


@app.get("/api/alert-thresholds")
async def get_alert_thresholds():
    query = """
        SELECT *
        FROM alert_thresholds
        ORDER BY priority ASC;
    """
    rows = await cached_query(query, fetch="all", ttl=30, db=database2)
    return [dict(r) for r in rows]


@app.put("/api/update-alert-threshold/update/{id}")
async def update_alert_threshold(id: int, data: AlertThresholdUpdate):
    check_query = """
        SELECT id
        FROM alert_thresholds
        WHERE id = :id
    """
    row = await database2.fetch_one(query=check_query, values={"id": id})

    if not row:
        raise HTTPException(status_code=404, detail="Alert threshold not found.")

    update_fields = []
    values = {"id": id}

    if data.threshold_seconds is not None:
        update_fields.append("threshold_seconds = :threshold_seconds")
        values["threshold_seconds"] = data.threshold_seconds

    if data.severity is not None:
        update_fields.append("severity = :severity")
        values["severity"] = data.severity

    if data.priority is not None:
        update_fields.append("priority = :priority")
        values["priority"] = data.priority

    if not update_fields:
        raise HTTPException(
            status_code=400,
            detail="Please provide at least one field to update."
        )

    update_fields.append("updated_at = CURRENT_TIMESTAMP")

    query = f"""
        UPDATE alert_thresholds
        SET {', '.join(update_fields)}
        WHERE id = :id
    """

    try:
        await database2.execute(query=query, values=values)
        return {
            "status": "success",
            "message": "Alert threshold updated successfully.",
            "id": id
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/health")
async def health_check():
    try:
        await database2.fetch_one("SELECT 1")
        db_status = "ok"
    except Exception:
        db_status = "error"

    try:
        r = await init_redis()
        await r.ping()
        redis_status = "ok"
    except Exception:
        redis_status = "error"

    notifier_running = notifier_task is not None and not notifier_task.done()
    worker_running = alert_worker_task is not None and not alert_worker_task.done()
    subscriber_running = redis_sub_task is not None and not redis_sub_task.done()

    all_ok = db_status == "ok" and notifier_running and worker_running

    return {
        "status": "healthy" if all_ok else "degraded",
        "database": db_status,
        "redis": redis_status,
        "notifier_running": notifier_running,
        "alert_worker_running": worker_running,
        "redis_subscriber_running": subscriber_running,
        "active_ws_connections": len(manager.active_connections),
        "timestamp": datetime.now(ist).isoformat()
    }


def group_by_call_id(records: list[dict]) -> list[dict]:
    def parse_date(rec):
        val = rec.get("added_date")
        if isinstance(val, str):
            try:
                return datetime.fromisoformat(val)
            except (ValueError, TypeError):
                return datetime.min
        elif isinstance(val, datetime):
            return val
        return datetime.min

    grouped = {}
    for r in records:
        cid = r.get("call_id")
        grouped.setdefault(cid, []).append(r)

    result = []
    for cid, recs in grouped.items():
        recs_sorted = sorted(recs, key=parse_date, reverse=True)
        result.append({"call_id": cid, "records": recs_sorted})

    result.sort(key=lambda g: parse_date(g["records"][0]), reverse=True)

    return result


async def fetch_current_data(query) -> list[dict]:
    rows = await database2.fetch_all(query)
    data = []
    for row in rows:
        d = dict(row)
        for k, v in d.items():
            if isinstance(v, datetime):
                d[k] = v.isoformat()
        data.append(d)
    return data


async def get_alert_flow_status(call_id) -> str | None:
    if not call_id:
        return None
    q = """
        SELECT status
        FROM alert_escalation_flow
        WHERE call_id = :call_id
        LIMIT 1;
    """
    row = await database2.fetch_one(q, {"call_id": call_id})
    if row:
        return dict(row).get("status")
    return None


async def attach_level_info_to_groups(grouped_data: list[dict]) -> list[dict]:
    for group in grouped_data:
        call_id = group.get("call_id")
        records = group.get("records", [])
        latest_record = records[0] if records else {}

        alert_flow_status = latest_record.get("alert_flow_status")
        if alert_flow_status is None:
            alert_flow_status = await get_alert_flow_status(call_id)

        group["alert_flow_status"] = alert_flow_status

        if await is_closed(call_id):
            action_details = await get_closed_details(call_id)
            current_level = to_int(action_details.get("action_by_level")) or 1
            group["is_closed"] = True
            group["action_details"] = action_details
        else:
            current_level = await get_or_init_escalation_level(
                call_id, latest_record.get("added_date"), is_denial=True
            )
            group["is_closed"] = False

        level_info = get_level_info_for_level(current_level)
        group["current_level"] = current_level
        group["current_role"] = level_info["role"]
        group["current_level_minutes"] = level_info["minutes"]
        group["severity"] = SEVERITY_BY_LEVEL.get(current_level, "LOW")

    return grouped_data


@app.websocket("/ws/denial_alerts")
async def websocket_denial_alerts(websocket: WebSocket):
    await websocket.accept()
 
    last_sent_ids: set = set()
    notify_event = asyncio.Event()
 
    date_param = websocket.query_params.get("date")
 
    if date_param:
        try:
            selected_date = datetime.strptime(date_param, "%Y-%m-%d").date()
            date_condition = f"d.added_date::date = '{selected_date}'"
        except ValueError:
            await websocket.send_json({
                "type": "ERROR",
                "message": "Invalid date format! Use ?date=YYYY-MM-DD"
            })
            await websocket.close()
            return
    else:
        selected_date = None
        date_condition = "d.added_date::date = CURRENT_DATE"
 
    query = f"""
        SELECT d.*,
               af.status AS alert_flow_status
        FROM denial_escalation_master d
        LEFT JOIN LATERAL (
            SELECT status
            FROM alert_escalation_flow
            WHERE call_id = d.call_id
            LIMIT 1
        ) af ON TRUE
        WHERE d.escalate_status = '1' 
        AND (d.is_deleted = FALSE OR d.is_deleted IS NULL)
        AND {date_condition}
        ORDER BY d.added_date DESC;
    """
 
    def sort_grouped_desc(grouped):
        if isinstance(grouped, dict):
            grouped = list(grouped.values())
        
        if not isinstance(grouped, list):
            return grouped
            
        def get_latest_date(group_item):
            if isinstance(group_item, dict):
                records = group_item.get("records", [])
                if records and len(records) > 0:
                    val = records[0].get("added_date")
                    if val:
                        try:
                            return datetime.fromisoformat(str(val))
                        except:
                            return datetime.min
            return datetime.min

        try:
            return sorted(grouped, key=get_latest_date, reverse=True)
        except Exception as e:
            print(f"Sort Error: {e}")
            return grouped
 
    async def send_if_changed():
        nonlocal last_sent_ids
        current_data = await fetch_current_data(query)
        current_ids = {d["id"] for d in current_data}
 
        if current_ids != last_sent_ids:
            grouped_current = group_by_call_id(current_data)
            grouped_current = await attach_level_info_to_groups(grouped_current)
            grouped_current = sort_grouped_desc(grouped_current)
            
            await websocket.send_json({
                "type": "INITIAL_LOAD",
                "count": len(grouped_current),
                "data": grouped_current
            })
            last_sent_ids = current_ids
 
    def on_notify(conn, pid, channel, payload):
        notify_event.set()
 
    client_alive = True
 
    try:
        initial_data = await fetch_current_data(query)
        last_sent_ids = {d["id"] for d in initial_data}
 
        grouped_initial = group_by_call_id(initial_data)
        grouped_initial = await attach_level_info_to_groups(grouped_initial)
        grouped_initial = sort_grouped_desc(grouped_initial)
        
        await websocket.send_json({
            "type": "INITIAL_LOAD",
            "count": len(grouped_initial),
            "selected_date": str(selected_date) if selected_date else "today",
            "data": grouped_initial
        })
 
        async with database2.connection() as db_connection:
            raw_conn = db_connection.raw_connection
            await raw_conn.add_listener("denial_escalation_channel", on_notify)
 
            try:
                while client_alive:
                    try:
                        await asyncio.wait_for(notify_event.wait(), timeout=30)
                    except asyncio.TimeoutError:
                        pass
 
                    notify_event.clear()
 
                    try:
                        await send_if_changed()
                    except (WebSocketDisconnect, RuntimeError):
                        print("🔌 Client disconnected during send — stopping listener loop")
                        client_alive = False
                        break
 
            finally:
                try:
                    await raw_conn.remove_listener("denial_escalation_channel", on_notify)
                except Exception:
                    pass
 
    except WebSocketDisconnect:
        print("Frontend disconnected from WebSocket")
 
    except Exception as e:
        import traceback
        error_trace = traceback.format_exc()
        print(f"WebSocket Error: {e}\n{error_trace}")
 
        try:
            if client_alive:
                await websocket.send_json({
                    "type": "ERROR",
                    "message": str(e),
                    "trace": error_trace
                })
        except Exception:
            pass
 
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


LEVEL_INFO_CENTRAL = {
    1: {"role": "MDT",                     "minutes": 0},
    2: {"role": "District Manager (DM)",   "minutes": 10},
    3: {"role": "Zonal Manager (ZM)",      "minutes": 20},
    4: {"role": "Operations Manager (OM)", "minutes": 30},
    5: {"role": "State Head (SH)",         "minutes": 45},
    6: {"role": "COO",                     "minutes": 60},
    7: {"role": "CBO",                     "minutes": 75},
}
SEVERITY_BY_LEVEL = {
    1: "LOW",       
    2: "LOW",       
    3: "MEDIUM",    
    4: "MEDIUM",    
    5: "HIGH",      
    6: "HIGH",      
    7: "CRITICAL",  
}
SORTED_LEVELS = sorted(
    LEVEL_INFO_CENTRAL.keys(),
    key=lambda l: LEVEL_INFO_CENTRAL[l]["minutes"]
)

ESC_LEVEL_REDIS_PREFIX      = "esc_level:"
ESC_ESCALATED_AT_PREFIX     = "esc_escalated_at:"
ESC_ACTION_TAKEN_PREFIX     = "esc_action_taken:"
ESC_CLOSED_PREFIX           = "esc_closed:"
ESC_BUMP_LOCK_KEY           = "esc_bump_leader_lock"
ESC_BUMP_LOCK_TTL_MS        = 30000
_esc_bump_instance_id       = str(uuid.uuid4())

def normalize_vehicle_number(v) -> str:
    if not v:
        return ""
    s = str(v).upper()
    for ch in [" ", "-", ".", "_", "/"]:
        s = s.replace(ch, "")
    return s.strip()

def filter_payloads_by_district(payloads: list, district_str: str) -> list:
    if not district_str or not district_str.strip():
        return payloads
    
    districts_list = [d.strip().lower() for d in district_str.split(",") if d.strip()]
    
    if not districts_list:
        return payloads

    filtered = []
    for p in payloads:
        alert_district = (p.get("district") or p.get("dst_name") or "")
        if alert_district and alert_district.strip().lower() in districts_list:
            filtered.append(p)
    return filtered

def extract_ambulance_number_from_payload(payload: dict) -> str:
    amb = (
        payload.get("ambulance_no")
        or payload.get("amb_no")
        or payload.get("vehicleNumber")
    )

    if not amb:
        dr = payload.get("denial_record") or {}
        amb = dr.get("amb_no") or dr.get("ambulance_no")

    if not amb:
        for ca in (payload.get("central_alerts") or []):
            amb = ca.get("ambulance_no") or ca.get("amb_no")
            if amb:
                break

    return normalize_vehicle_number(amb)


async def send_fcm_push(token: str, title: str, body: str, data: dict = None, vehicle_number: str = None):
    if not token:
        return

    try:
        firebase_admin.get_app()
    except ValueError:
        logger.error("❌ FCM ERROR: Firebase Admin SDK not initialized.")
        return

    try:
        clean_data = {
            "type": "Late",
            "title": title,
            "message": body,
            "discription": body,
        }

        if data:
            for k, v in data.items():
                clean_data[k] = str(v) if v is not None else ""

        message = messaging.Message(
            token=token,
            data=clean_data,
            android=messaging.AndroidConfig(priority="high"),
            apns=messaging.APNSConfig(
                headers={"apns-priority": "10"},
                payload=messaging.APNSPayload(aps=messaging.Aps(content_available=True))
            )
        )

        loop = asyncio.get_event_loop()
        response = await loop.run_in_executor(None, lambda: messaging.send(message))
        logger.info(f"✅ FCM SUCCESS: token={token[:20]}... msg_id={response}")

    except Exception as e:
        error_str = str(e).lower()
        
        if "notregistered" in error_str or "invalid-registration-token" in error_str:
            logger.warning(f"⚠️ FCM Token Expired. Auto-removing from Redis: token={token[:20]}...")
            
            if vehicle_number:
                try:
                    await redis_client.delete(f"fcm_token:{vehicle_number}")
                    logger.info(f"🧹 Removed invalid FCM token from Redis for vehicle: {vehicle_number}")
                except Exception as del_err:
                    logger.error(f"Failed to delete invalid FCM token from Redis: {del_err}")
        else:
            logger.error(f"❌ send_fcm_push FAILED: {error_str}")


def get_level_for_elapsed_minutes(elapsed_minutes: int) -> int:
    current_level = 1
    for lvl in SORTED_LEVELS:
        if elapsed_minutes >= LEVEL_INFO_CENTRAL[lvl]["minutes"]:
            current_level = lvl
    return current_level


def get_level_info_for_level(level: int) -> dict:
    return LEVEL_INFO_CENTRAL.get(level, LEVEL_INFO_CENTRAL[1])


def elapsed_minutes_since(added_date) -> int:
    if isinstance(added_date, str):
        added_date = added_date.replace("T", " ").split(".")[0]
    
    dt = to_datetime(added_date)
    if not dt:
        return 0
    
    if dt.tzinfo is None:
        dt = ist.localize(dt)
        
    now = datetime.now(ist)
    
    return max(0, int((now - dt).total_seconds() // 60))


async def fetch_central_alerts(call_id) -> list:
    rows = await database2.fetch_all(
        """
        SELECT alert_id, alert_type, incident_id, system_type, severity,
               ambulance_no, escalated_deny_remark, division, district,
               inc_latitude, inc_longitude, amb_lat, amb_long,
               inc_datetime, pilot_name, pilot_mobile,
               paramedic_name, paramedic_mobile, created_date,
               updated_date, escalate_status, is_deleted,
               escalated_date, cancel_date, escalated_by,
               cancel_by, remark
        FROM public.central_alerts
        WHERE CAST(alert_id AS text) = CAST(:call_id AS text)
        """,
        {"call_id": str(call_id)},
    )
    return [serialize_row(r) for r in rows]


async def fetch_denial_record(call_id: str) -> dict:
    row = await database2.fetch_one(
        """
        SELECT id, mysql_id, call_id, amb_no, amb_default_mobile, caller_no,
               hp_name, challenge_val, meaning, denial_remark,
               alert_type, added_by, added_date
        FROM public.denial_escalation_master
        WHERE CAST(call_id AS text) = :call_id
        ORDER BY added_date DESC LIMIT 1
        """,
        {"call_id": str(call_id)},
    )
    return serialize_row(row) if row else {}


async def build_escalation_payload(
    call_id: str,
    denial_record: dict,
    current_level: int,
    event_type: str = "new_escalation_alert",
    extra: dict = None,
    central_alerts_data: list = None
) -> dict:
    if central_alerts_data is not None:
        central_alerts = central_alerts_data
    else:
        central_alerts = await fetch_central_alerts(call_id)
        
    level_info = get_level_info_for_level(current_level)
    severity = SEVERITY_BY_LEVEL.get(current_level, "LOW")

    payload = {
        "type": event_type,
        "call_id": call_id,
        "denial_record": denial_record,
        "central_alerts": central_alerts,
        "current_level": current_level,
        "current_role": level_info["role"],
        "current_level_minutes": level_info["minutes"],
        "severity": severity,
        "escalated_at": datetime.utcnow().isoformat(),
    }
    if extra:
        payload.update(extra)
    return payload


async def attach_sla_info_to_alerts(alerts: list) -> list:
    if not alerts:
        return alerts

    try:
        thresholds = await get_active_thresholds()
    except Exception as e:
        logger.error(f"attach_sla: thresholds fetch failed: {e}")
        thresholds = []

    incident_ids = []
    for a in alerts:
        inc_id = str(a.get("incident_id") or a.get("call_id") or "")
        if inc_id and inc_id != "0" and inc_id not in incident_ids:
            incident_ids.append(inc_id)

    rtm_data = {}
    if incident_ids:
        try:
            placeholders = ", ".join([f":id{i}" for i in range(len(incident_ids))])
            params = {f"id{i}": incident_ids[i] for i in range(len(incident_ids))}
            query = f"""
                SELECT * FROM rtm_dashboard
                WHERE CAST(inc_ref_id AS text) IN ({placeholders})
            """
            rtm_rows = await database2.fetch_all(query, params)
            
            rtm_list = []
            for r in rtm_rows:
                rtm_list.append(normalize_row(r))
            rtm_list = await fetch_and_merge_driver_parameters(incident_ids, rtm_list)
            
            for r in rtm_list:
                rtm_data[str(r.get("inc_ref_id"))] = r
        except Exception as e:
            logger.error(f"attach_sla: rtm_dashboard fetch failed: {e}")

    for alert in alerts:
        alert_type = alert.get("alert_type", "")
        incident_id = str(alert.get("incident_id") or alert.get("call_id") or "")

        rtm_row = rtm_data.get(incident_id, {})

        amb_area = rtm_row.get("amb_working_area")
        amb_area_type = ""
        if str(amb_area) == "1":
            amb_area_type = "Rural"
        elif str(amb_area) == "2":
            amb_area_type = "Urban"

        threshold_seconds = None
        for t in thresholds:
            if t.get("alert_type") != alert_type:
                continue
            t_amb_area = t.get("amb_area")
            if t_amb_area is not None and str(t_amb_area) != str(amb_area):
                continue
            threshold_seconds = int(t.get("threshold_seconds") or 0)
            break

        now = datetime.now(ist)
        def make_aware(dt):
            if dt and dt.tzinfo is None:
                return ist.localize(dt)
            return dt

        inc_dispatch_dt = make_aware(to_datetime(rtm_row.get("inc_datetime")))
            
        ack_dt = make_aware(to_datetime(rtm_row.get("acknowledge")))
        start_dt = make_aware(to_datetime(rtm_row.get("start_from_base_loc")))
        scene_dt = make_aware(to_datetime(rtm_row.get("at_scene")))
        handover_dt = make_aware(to_datetime(rtm_row.get("patient_handover")))
        back_base_dt = make_aware(to_datetime(rtm_row.get("back_to_base_loc")))

        ack_done = ack_dt is not None
        start_done = start_dt is not None
        scene_done = scene_dt is not None
        back_base_done = back_base_dt is not None

        actual_seconds = None
        breach_reason = ""
        hin_breach_reason = ""
        is_pending = False

        if alert_type == "MDT_NOT_LOGGED_IN":
            pilot_login_out = rtm_row.get("pilot_login_out")
            actual_seconds = 0
            breach_reason = f"MDT not logged in — pilot login status: {pilot_login_out}"
            hin_breach_reason = f"MDT लॉग इन नहीं है — पायलट लॉगिन स्टेटस: {pilot_login_out}"

        elif alert_type == "ACK_DELAY":
            if inc_dispatch_dt:
                if ack_done:
                    actual_seconds = int((ack_dt - inc_dispatch_dt).total_seconds())
                else:
                    actual_seconds = int((now - inc_dispatch_dt).total_seconds())
                    is_pending = True

            if actual_seconds is not None and threshold_seconds is not None and actual_seconds > 0:
                breach_seconds = max(0, actual_seconds - threshold_seconds)
                pend_text = " (still pending)" if is_pending else ""
                hin_pend_text = " (अभी लंबित)" if is_pending else ""
                
                breach_reason = (
                    f"Acknowledge delay — ambulance took {format_seconds_human(actual_seconds)}{pend_text} "
                    f"to acknowledge the call, {format_seconds_human(breach_seconds)} over the "
                    f"{format_seconds_human(threshold_seconds)} SLA limit"
                    + (f" ({amb_area_type} area)" if amb_area_type else "")
                )
                hin_breach_reason = (
                    f"स्वीकृति में देरी — एम्बुलेंस को कॉल स्वीकार करने में {format_seconds_human(actual_seconds)} लगे{hin_pend_text}, "
                    f"जो {format_seconds_human(threshold_seconds)} की SLA सीमा से {format_seconds_human(breach_seconds)} अधिक है"
                    + (f" ({amb_area_type} क्षेत्र)" if amb_area_type else "")
                )

        elif alert_type == "START_DELAY":
            if inc_dispatch_dt:
                if start_done:
                    actual_seconds = int((start_dt - inc_dispatch_dt).total_seconds())
                else:
                    actual_seconds = int((now - inc_dispatch_dt).total_seconds())
                    is_pending = True

            if actual_seconds is not None and threshold_seconds is not None and actual_seconds > 0:
                breach_seconds = max(0, actual_seconds - threshold_seconds)
                pend_text = " (still pending)" if is_pending else ""
                hin_pend_text = " (अभी लंबित)" if is_pending else ""
                
                breach_reason = (
                    f"Start from base delay — ambulance took {format_seconds_human(actual_seconds)}{pend_text} "
                    f"to depart from base, {format_seconds_human(breach_seconds)} over the "
                    f"{format_seconds_human(threshold_seconds)} SLA limit"
                    + (f" ({amb_area_type} area)" if amb_area_type else "")
                )
                hin_breach_reason = (
                    f"बेस से रवाना होने में देरी — एम्बुलेंस को बेस से निकलने में {format_seconds_human(actual_seconds)} लगे{hin_pend_text}, "
                    f"जो {format_seconds_human(threshold_seconds)} की SLA सीमा से {format_seconds_human(breach_seconds)} अधिक है"
                    + (f" ({amb_area_type} क्षेत्र)" if amb_area_type else "")
                )

        elif alert_type == "AT_SCENE_DELAY":
            if inc_dispatch_dt:
                if scene_done:
                    actual_seconds = int((scene_dt - inc_dispatch_dt).total_seconds())
                else:
                    actual_seconds = int((now - inc_dispatch_dt).total_seconds())
                    is_pending = True

            if actual_seconds is not None and threshold_seconds is not None and actual_seconds > 0:
                breach_seconds = max(0, actual_seconds - threshold_seconds)
                pend_text = " (still at scene)" if is_pending else ""
                hin_pend_text = " (अभी घटनास्थल पर)" if is_pending else ""
                
                breach_reason = (
                    f"At scene delay — ambulance spent {format_seconds_human(actual_seconds)}{pend_text} "
                    f"at the scene, {format_seconds_human(breach_seconds)} over the "
                    f"{format_seconds_human(threshold_seconds)} SLA limit"
                    + (f" ({amb_area_type} area)" if amb_area_type else "")
                )
                hin_breach_reason = (
                    f"घटनास्थल पर देरी — एम्बुलेंस ने घटनास्थल पर {format_seconds_human(actual_seconds)} बिताए{hin_pend_text}, "
                    f"जो {format_seconds_human(threshold_seconds)} की SLA सीमा से {format_seconds_human(breach_seconds)} अधिक है"
                    + (f" ({amb_area_type} क्षेत्र)" if amb_area_type else "")
                )

        elif alert_type == "BACK_TO_BASE_DELAY":
            if back_base_done and handover_dt:
                actual_seconds = int((back_base_dt - handover_dt).total_seconds())
            elif not back_base_done and handover_dt:
                actual_seconds = int((now - handover_dt).total_seconds())
                is_pending = True

            if actual_seconds is not None and threshold_seconds is not None and actual_seconds > 0:
                breach_seconds = max(0, actual_seconds - threshold_seconds)
                pend_text = " (not returned yet)" if is_pending else ""
                hin_pend_text = " (अभी बेस नहीं लौटा)" if is_pending else ""
                
                breach_reason = (
                    f"Back to base delay — ambulance took {format_seconds_human(actual_seconds)}{pend_text} "
                    f"to return to base after patient handover, {format_seconds_human(breach_seconds)} over the "
                    f"{format_seconds_human(threshold_seconds)} SLA limit"
                    + (f" ({amb_area_type} area)" if amb_area_type else "")
                )
                hin_breach_reason = (
                    f"बेस वापसी में देरी — एम्बुलेंस को मरीज को सौंपने के बाद बेस लौटने में {format_seconds_human(actual_seconds)} लगे{hin_pend_text}, "
                    f"जो {format_seconds_human(threshold_seconds)} की SLA सीमा से {format_seconds_human(breach_seconds)} अधिक है"
                    + (f" ({amb_area_type} क्षेत्र)" if amb_area_type else "")
                )

        breach_seconds = None
        if actual_seconds is not None and threshold_seconds is not None:
            breach_seconds = max(0, actual_seconds - threshold_seconds)

        alert["sla_threshold_seconds"] = threshold_seconds
        alert["sla_actual_seconds"] = actual_seconds
        alert["sla_breach_seconds"] = breach_seconds
        alert["sla_breach_reason"] = breach_reason if breach_reason else f"{alert_type} — waiting for SLA data."
        alert["hin_sla_breach_reason"] = hin_breach_reason if hin_breach_reason else f"{alert_type} — SLA डेटा का इंतज़ार है।"
        alert["amb_area"] = amb_area
        alert["amb_area_type"] = amb_area_type
        
        alert["call_type"] = rtm_row.get("call_type")

        alert["acknowledge_time"] = rtm_row.get("acknowledge")
        alert["start_time"] = rtm_row.get("start_from_base_loc")
        alert["scene_time"] = rtm_row.get("at_scene")
        alert["handover_time"] = rtm_row.get("patient_handover")
        alert["back_to_base_time"] = rtm_row.get("back_to_base_loc")

    return alerts


async def build_all_escalation_payloads(requested_level: int = None) -> list:
    global _payload_cache, _payload_locks
    cache_key = f"esc_payloads_{requested_level}"
    now = time.time()
    
    if cache_key in _payload_cache and now < _payload_cache[cache_key]["expiry"]:
        return _payload_cache[cache_key]["data"]

    if cache_key not in _payload_locks:
        _payload_locks[cache_key] = asyncio.Lock()
        
    async with _payload_locks[cache_key]:
        if cache_key in _payload_cache and time.time() < _payload_cache[cache_key]["expiry"]:
            return _payload_cache[cache_key]["data"]
        
        denial_rows = []
        if requested_level is None or requested_level != 1:
            denial_rows = await database2.fetch_all(
                """
                SELECT id, mysql_id, call_id, amb_no, amb_default_mobile, caller_no,
                       hp_name, challenge_val, meaning, denial_remark,
                       alert_type, added_by, added_date, severity, dst_name, escalate_status
                FROM public.denial_escalation_master
                WHERE added_date >= CURRENT_DATE AND added_date < CURRENT_DATE + INTERVAL '1 day'
                ORDER BY added_date DESC
                LIMIT 5000
                """
            )

        central_rows = await database2.fetch_all(
            """
            SELECT *
            FROM public.central_alerts
            WHERE created_date >= CURRENT_DATE AND created_date < CURRENT_DATE + INTERVAL '1 day'
            AND escalate_status = '1'
            AND is_deleted = false
            ORDER BY created_date DESC
            LIMIT 5000
            """
        )

        unified_alerts = []

        central_groups_map = {}
        for record in central_rows:
            c = serialize_row(record)
            c["record_source"] = "central"
            c["sort_time"] = c.get("created_date")
            
            inc_id = str(c.get("incident_id") or "")
            
            if requested_level == 1:
                group_key = f"alert_{c.get('alert_id')}"
            else:
                group_key = inc_id if inc_id and inc_id != "0" else f"alert_{c.get('alert_id')}"
            
            if group_key not in central_groups_map:
                central_groups_map[group_key] = {
                    "incident_id": inc_id if inc_id and inc_id != "0" else None,
                    "group_key": group_key,
                    "record_source": "central",
                    "sort_time": c.get("sort_time"),
                    "district": c.get("district"),
                    "division": c.get("division"),
                    "ambulance_no": c.get("ambulance_no"),
                    "records": []
                }
            central_groups_map[group_key]["records"].append(c)
            if c.get("sort_time") and (not central_groups_map[group_key].get("sort_time") or c["sort_time"] > central_groups_map[group_key]["sort_time"]):
                central_groups_map[group_key]["sort_time"] = c["sort_time"]
                
        unified_alerts.extend(central_groups_map.values())

        denial_groups_map = {}
        for record in denial_rows:
            d = serialize_row(record)
            cid = d.get("call_id")
            if not cid:
                continue
            d["district"] = d.get("dst_name")
            
            if cid not in denial_groups_map:
                denial_groups_map[cid] = {
                    "call_id": cid,
                    "record_source": "denial",
                    "sort_time": d.get("added_date"),
                    "amb_no": d.get("amb_no"),
                    "alert_type": d.get("alert_type"),
                    "severity": d.get("severity"),
                    "escalate_status": d.get("escalate_status"),
                    "district": d.get("district"),
                    "records": []
                }
            denial_groups_map[cid]["records"].append(d)
            
        unified_alerts.extend(denial_groups_map.values())

        unified_alerts.sort(key=lambda x: x.get("sort_time") or "", reverse=True)

        all_ids = []
        for a in unified_alerts:
            if a.get("record_source") == "central":
                for rec in a.get("records", []):
                    aid = str(rec.get("alert_id") or "")
                    if aid and aid != "0":
                        all_ids.append(aid)
            else:
                cid = str(a.get("call_id") or "")
                if cid and cid != "0":
                    all_ids.append(cid)
        
        closed_map = {}
        level_map = {}
        if all_ids:
            closed_keys = [f"{ESC_CLOSED_PREFIX}{id}" for id in all_ids]
            level_keys = [f"{ESC_LEVEL_REDIS_PREFIX}{id}" for id in all_ids]
            
            closed_vals, level_vals = await asyncio.gather(
                redis_client.mget(closed_keys),
                redis_client.mget(level_keys)
            )
            closed_map = {all_ids[i]: closed_vals[i] for i in range(len(all_ids))}
            level_map = {all_ids[i]: level_vals[i] for i in range(len(all_ids))}

        filtered_alerts = []
        for alert in unified_alerts:
            is_denial = (alert.get("record_source") == "denial")
            
            if is_denial:
                call_id = str(alert.get("call_id") or "")
                if not call_id or call_id == "0": continue

                closed_json = closed_map.get(call_id)
                if closed_json:
                    try:
                        action_details = json.loads(closed_json)
                        current_level = to_int(action_details.get("action_by_level")) or 1
                        alert["is_closed"] = True
                        alert["action_details"] = action_details
                    except Exception:
                        current_level = 1
                        alert["is_closed"] = True
                else:
                    alert["is_closed"] = False
                    current_level = to_int(level_map.get(call_id))
                    elapsed = elapsed_minutes_since(alert.get("sort_time"))
                    time_based_level = get_level_for_elapsed_minutes(elapsed)
                    if time_based_level < 2: time_based_level = 2
                    time_based_level = min(time_based_level, 7)

                    if current_level is None:
                        current_level = time_based_level
                        await redis_client.set(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}", str(current_level))
                    elif time_based_level > current_level:
                        current_level = time_based_level
                        await redis_client.set(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}", str(current_level))
                
                if requested_level is not None and current_level != requested_level: continue

                level_info = get_level_info_for_level(current_level)
                alert["current_level"] = current_level
                alert["current_role"] = level_info["role"]
                alert["current_level_minutes"] = level_info["minutes"]
                alert["severity"] = SEVERITY_BY_LEVEL.get(current_level, "LOW")
                alert["type"] = "current_escalation"
                alert["escalated_at"] = datetime.now(ist).isoformat()
                filtered_alerts.append(alert)
                
            else:
                max_level = 1
                any_closed = False
                action_details = None
                
                for rec in alert.get("records", []):
                    aid = str(rec.get("alert_id") or "")
                    if not aid or aid == "0": continue
                        
                    closed_json = closed_map.get(aid)
                    if closed_json:
                        any_closed = True
                        try:
                            ad = json.loads(closed_json)
                            if ad: action_details = ad
                            lvl = to_int(ad.get("action_by_level")) or 1
                        except Exception:
                            lvl = 1
                        rec["is_closed"] = True
                        rec["action_details"] = ad
                    else:
                        rec["is_closed"] = False
                        lvl = to_int(level_map.get(aid))
                        elapsed = elapsed_minutes_since(rec.get("sort_time"))
                        time_based_level = get_level_for_elapsed_minutes(elapsed)
                        
                        # NEW: MDT_NOT_LOGGED_IN alert hamesha DM (Level 2) se shuru hoga
                        if rec.get("alert_type") == "MDT_NOT_LOGGED_IN" and time_based_level < 2:
                            time_based_level = 2
                            
                        time_based_level = min(time_based_level, 7)

                        if lvl is None:
                            lvl = time_based_level
                            await redis_client.set(f"{ESC_LEVEL_REDIS_PREFIX}{aid}", str(lvl))
                        elif time_based_level > lvl:
                            lvl = time_based_level
                            await redis_client.set(f"{ESC_LEVEL_REDIS_PREFIX}{aid}", str(lvl))
                    
                    if lvl > max_level: max_level = lvl
                    
                    rec_lvl_info = get_level_info_for_level(lvl)
                    rec["current_level"] = lvl
                    rec["current_role"] = rec_lvl_info["role"]
                    rec["current_level_minutes"] = rec_lvl_info["minutes"]
                    rec["severity"] = SEVERITY_BY_LEVEL.get(lvl, "LOW")
                    rec["type"] = "current_escalation"
                    rec["escalated_at"] = datetime.now(ist).isoformat()

                alert["is_closed"] = any_closed
                if any_closed and action_details:
                    alert["action_details"] = action_details
                    
                current_level = max_level
                if requested_level is not None and current_level != requested_level: continue
                    
                level_info = get_level_info_for_level(current_level)
                alert["current_level"] = current_level
                alert["current_role"] = level_info["role"]
                alert["current_level_minutes"] = level_info["minutes"]
                alert["severity"] = SEVERITY_BY_LEVEL.get(current_level, "LOW")
                alert["type"] = "current_escalation"
                alert["escalated_at"] = datetime.now(ist).isoformat()
                filtered_alerts.append(alert)

        all_central_records_flat = []
        for alert in filtered_alerts:
            if alert.get("record_source") == "central":
                all_central_records_flat.extend(alert.get("records", []))
                
        if all_central_records_flat:
            await attach_sla_info_to_alerts(all_central_records_flat)

        FIELDS_TO_LIFT = [
            "system_type", "inc_latitude", "inc_longitude", "amb_lat", "amb_long", 
            "inc_datetime", "pilot_name", "pilot_mobile", "paramedic_name", "paramedic_mobile", 
            "amb_area", "amb_area_type", "call_type", "acknowledge_time", "start_time", 
            "scene_time", "handover_time", "back_to_base_time"
        ]

        for alert in filtered_alerts:
            is_denial = alert.get("record_source") == "denial"
            
            if requested_level == 1:
                alert.pop("escalated_at", None)
                alert.pop("updated_date", None)
                alert.pop("current_level_minutes", None)
                
            if is_denial:
                keys_to_remove = ["sla_breach_reason", "hin_sla_breach_reason", "sla_threshold_seconds", "sla_actual_seconds", "sla_breach_seconds", "amb_area", "amb_area_type", "call_type"]
                for k in keys_to_remove:
                    alert.pop(k, None)
            else:
                if requested_level != 1 and alert.get("records"):
                    first_rec = alert["records"][0]
                    for field in FIELDS_TO_LIFT:
                        if field in first_rec:
                            val = first_rec.get(field)
                            if isinstance(val, datetime):
                                val = val.strftime("%Y-%m-%d %H:%M:%S")
                            alert[field] = val
                            for rec in alert["records"]:
                                rec.pop(field, None)
                
                for rec in alert.get("records", []):
                    if requested_level == 1:
                        rec.pop("escalated_at", None)
                        rec.pop("updated_date", None)
                        rec.pop("current_level_minutes", None)
                    
                    if rec.get("alert_type"):
                        rec["alert_type"] = rec["alert_type"].replace("_", " ")
                    if rec.get("remark"):
                        rec["remark"] = rec["remark"].replace("_", " ")
                        
                    for d_key in ["created_date", "updated_date", "inc_datetime", "escalated_date", "cancel_date", "added_date", "sort_time"]:
                        d_val = rec.get(d_key)
                        if d_val and isinstance(d_val, str) and "T" in d_val:
                            try: rec[d_key] = d_val.replace("T", " ").split(".")[0]
                            except: pass

            if alert.get("alert_type") and is_denial:
                alert["alert_type"] = alert["alert_type"].replace("_", " ")
                
            for d_key in ["created_date", "updated_date", "inc_datetime", "escalated_date", "cancel_date", "added_date", "sort_time"]:
                d_val = alert.get(d_key)
                if d_val and isinstance(d_val, str) and "T" in d_val:
                    try: alert[d_key] = d_val.replace("T", " ").split(".")[0]
                    except: pass

            if is_denial and "records" in alert:
                for rec in alert["records"]:
                    if rec.get("alert_type"):
                        rec["alert_type"] = rec["alert_type"].replace("_", " ")
                    if rec.get("added_date") and isinstance(rec.get("added_date"), str) and "T" in rec.get("added_date"):
                        try: rec["added_date"] = rec["added_date"].replace("T", " ").split(".")[0]
                        except: pass

        if requested_level == 1:
            flat_alerts = []
            for group in filtered_alerts:
                if group.get("record_source") == "central":
                    records = group.pop("records", [])
                    for rec in records:
                        merged_rec = {**group, **rec}
                        flat_alerts.append(merged_rec)
                else:
                    flat_alerts.append(group)
            filtered_alerts = flat_alerts

        sig_set = set()
        for p in filtered_alerts:
            uid = str(p.get("group_key") or p.get("call_id") or p.get("alert_id") or p.get("incident_id"))
            lvl = p.get("current_level")
            is_cl = p.get("is_closed")
            sig_set.add(f"{uid}_{lvl}_{is_cl}")

        msg_dict = {
            "type": "INITIAL_LOAD",
            "count": len(filtered_alerts),
            "data": filtered_alerts,
            "vehicle_filter": None,
            "district_filter": None
        }
        _payload_cache[cache_key] = {
            "data": filtered_alerts,
            "json_str": json.dumps(msg_dict, default=str),
            "signature": sig_set,  
            "expiry": time.time() + 1.0
        }

        logger.info(f"BUILD PAYLOADS: returning {len(filtered_alerts)} alerts for level={requested_level}")
        return filtered_alerts


async def get_or_init_escalation_level(call_id: str, added_date, is_denial: bool = False, min_level: int = 1) -> int:
    key = f"{ESC_LEVEL_REDIS_PREFIX}{call_id}"
    raw = await redis_client.get(key)

    current_level = None
    if raw is not None:
        val = raw if isinstance(raw, str) else raw.decode()
        current_level = to_int(val)

    if is_denial and (current_level is None or current_level < 2):
        current_level = 2
        await redis_client.set(key, str(current_level))
        await redis_client.set(
            f"{ESC_ESCALATED_AT_PREFIX}{call_id}",
            datetime.utcnow().isoformat()
        )
        return current_level

    elapsed = elapsed_minutes_since(added_date)
    time_based_level = get_level_for_elapsed_minutes(elapsed)
    if is_denial and time_based_level < 2:
        time_based_level = 2
        
    # NEW: Agar kisi specific alert ka min_level 2 diya gaya hai (e.g., MDT_NOT_LOGGED_IN)
    if time_based_level < min_level:
        time_based_level = min_level
        
    time_based_level = min(time_based_level, 7)

    if current_level is None:
        current_level = time_based_level
        await redis_client.set(key, str(current_level))
        await redis_client.set(
            f"{ESC_ESCALATED_AT_PREFIX}{call_id}",
            datetime.utcnow().isoformat()
        )
        return current_level

    if time_based_level > current_level:
        current_level = time_based_level
        await redis_client.set(key, str(current_level))
        await redis_client.set(
            f"{ESC_ESCALATED_AT_PREFIX}{call_id}",
            datetime.utcnow().isoformat()
        )
        logger.info(
            f"LEVEL RECALC: call_id={call_id} upgraded to {current_level} "
            f"({LEVEL_INFO_CENTRAL[current_level]['role']}, elapsed={elapsed} min)"
        )

    return current_level

async def set_escalation_level(call_id: str, level: int):
    await redis_client.set(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}", str(level))
    await redis_client.set(
        f"{ESC_ESCALATED_AT_PREFIX}{call_id}",
        datetime.utcnow().isoformat()
    )


async def is_action_taken(call_id: str) -> bool:
    return (await redis_client.get(f"{ESC_ACTION_TAKEN_PREFIX}{call_id}")) is not None


async def is_closed(call_id: str) -> bool:
    return (await redis_client.get(f"{ESC_CLOSED_PREFIX}{call_id}")) is not None


async def get_closed_details(call_id: str) -> dict:
    raw = await redis_client.get(f"{ESC_CLOSED_PREFIX}{call_id}")
    if not raw:
        return {}
    try:
        val = raw if isinstance(raw, str) else raw.decode()
        return json.loads(val)
    except Exception:
        return {}


async def mark_action_taken(
    call_id: str,
    action_by: str,
    action_by_role: str,
    action_by_level: int,
    action_remark: str,
    action_type: str = "acknowledge",
) -> dict:
    action_details = {
        "call_id": call_id,
        "action_by": action_by,
        "action_by_role": action_by_role,
        "action_by_level": action_by_level,
        "action_remark": action_remark,
        "action_type": action_type,
        "action_taken_at": datetime.utcnow().isoformat(),
    }
    action_json = json.dumps(action_details)

    await redis_client.set(f"{ESC_ACTION_TAKEN_PREFIX}{call_id}", action_json)
    await redis_client.set(f"{ESC_CLOSED_PREFIX}{call_id}", action_json)

    await redis_client.delete(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}")
    await redis_client.delete(f"{ESC_ESCALATED_AT_PREFIX}{call_id}")

    return action_details


ESC_FLOW_LEVEL_MAP = {
    1: "pilot",
    2: "dm",
    3: "zm",
    4: "om",   
    5: "sh",   
    6: "coo",
    7: "cbo",
}

ROLE_NAMES = {
    1: "Pilot",
    2: "DM",
    3: "ZM",
    4: "OM",
    5: "SH",
    6: "COO",
    7: "CBO"
}

def safe_int(val):
    if val is None or str(val).strip() == "" or str(val).strip() == "None":
        return None
    try:
        return int(float(str(val).strip()))
    except (ValueError, TypeError):
        return None

async def update_escalation_flow(
    call_id: str,
    alert_id: str,
    level: int,
    event_type: str,
    action_by: str = None,
    action_remark: str = None,
    generated_at: str = None
):
    try:
        c_id = safe_int(call_id)
        a_id = safe_int(alert_id)
        lvl = safe_int(level)
        
        gen_dt = to_datetime(generated_at) if generated_at else None
        
        where_clauses = []
        params = {}
        if a_id is not None and a_id != 0:
            where_clauses.append("alert_id = :a_id")
            params["a_id"] = a_id
        if c_id is not None and c_id != 0:
            where_clauses.append("call_id = :c_id")
            params["c_id"] = c_id
            
        if not where_clauses:
            return

        query = f"""
            SELECT sr_no FROM alert_escalation_flow 
            WHERE {' OR '.join(where_clauses)}
            LIMIT 1
        """
        existing = await database2.fetch_one(query, params)

        if event_type == "NEW_ALERT":
            if not existing:
                role_prefix = ESC_FLOW_LEVEL_MAP.get(level)
                role_name = ROLE_NAMES.get(level, "Unknown")
                
                cols = ["alert_id", "call_id", "alert_generated_at", "level", "status", "is_closed", "created_at", "updated_at"]
                vals = [":alert_id", ":call_id", ":alert_generated_at", ":level", ":status", ":is_closed", "NOW()", "NOW()"]
                
                params_insert = {
                    "alert_id": a_id if a_id is not None else 0,
                    "call_id": c_id if c_id is not None else 0,
                    "alert_generated_at": gen_dt,
                    "level": lvl,
                    "status": f"Escalated To {role_name}",
                    "is_closed": 0
                }

                if role_prefix:
                    cols.append(f"{role_prefix}_send_datetime")
                    vals.append("NOW()")

                sql = f"""
                    INSERT INTO alert_escalation_flow ({', '.join(cols)})
                    VALUES ({', '.join(vals)})
                """
                await database2.execute(sql, params_insert)

        elif event_type == "LEVEL_BUMP":
            if not existing:
                await update_escalation_flow(call_id, alert_id, level, "NEW_ALERT", generated_at=generated_at)
                existing = await database2.fetch_one(query, params)
                if not existing: 
                    return

            role_prefix = ESC_FLOW_LEVEL_MAP.get(level)
            role_name = ROLE_NAMES.get(level, "Unknown")
            params_update = {
                "sr_no": existing["sr_no"],
                "level": lvl,
                "status": f"Escalated To {role_name}"
            }
            if role_prefix:
                sql = f"""
                    UPDATE alert_escalation_flow 
                    SET level = :level, status = :status, {role_prefix}_send_datetime = NOW(), updated_at = NOW()
                    WHERE sr_no = :sr_no
                """
            else:
                sql = """
                    UPDATE alert_escalation_flow 
                    SET level = :level, status = :status, updated_at = NOW()
                    WHERE sr_no = :sr_no
                """
            await database2.execute(sql, params_update)

        elif event_type == "ACTION_TAKEN":
            if not existing:
                return

            role_prefix = ESC_FLOW_LEVEL_MAP.get(level)
            params_update = {
                "sr_no": existing["sr_no"],
                "action_by": action_by,
                "status": "Closed",
                "is_closed": 1,
                "action_remark": action_remark
            }
            if role_prefix:
                sql = f"""
                    UPDATE alert_escalation_flow 
                    SET status = :status, is_closed = :is_closed, action_by = :action_by, 
                        {role_prefix}_action = :action_remark, {role_prefix}_action_datetime = NOW(),
                        updated_at = NOW()
                    WHERE sr_no = :sr_no
                """
            else:
                sql = """
                    UPDATE alert_escalation_flow 
                    SET status = :status, is_closed = :is_closed, action_by = :action_by, updated_at = NOW()
                    WHERE sr_no = :sr_no
                """
            await database2.execute(sql, params_update)

    except Exception as e:
        logger.error(f"Failed to update escalation flow: {e}")


async def try_acquire_bump_leadership() -> bool:
    if await redis_client.set(
        ESC_BUMP_LOCK_KEY, _esc_bump_instance_id,
        nx=True, px=ESC_BUMP_LOCK_TTL_MS
    ):
        return True
    current = await redis_client.get(ESC_BUMP_LOCK_KEY)
    if isinstance(current, bytes):
        current = current.decode()
    if current == _esc_bump_instance_id:
        await redis_client.pexpire(ESC_BUMP_LOCK_KEY, ESC_BUMP_LOCK_TTL_MS)
        return True
    return False


@app.websocket("/ws/escalation_alerts")
async def websocket_escalation_alerts(
    websocket: WebSocket,
    level: Optional[int] = Query(default=None),
    district: Optional[str] = Query(default=None), 
    user_id: str = "anonymous"
):
    if level is not None and (level < 1 or level > 7):
        await websocket.accept()
        await websocket.send_json({
            "type": "ERROR",
            "message": f"Invalid level: {level}. Must be 1-7.",
            "valid_levels": {
                1: "MDT", 2: "DM", 3: "ZM", 4: "OM",
                5: "SH", 6: "COO", 7: "CBO"
            }
        })
        await websocket.close(code=1008)
        return

    await _handle_escalation_ws(
        websocket,
        requested_level=level,
        district_filter=district, 
        user_id=user_id
    )


async def _handle_escalation_ws(websocket: WebSocket, requested_level: int, user_id: str, district_filter: str = None):
    conn_info = await manager.connect(websocket, user_id)
    queue = conn_info["queue"]

    vehicle_number = None
    vehicle_number_raw = None
    fcm_token = None

    if requested_level == 1:
        try:
            raw = await asyncio.wait_for(websocket.receive_text(), timeout=60)
            data = json.loads(raw)

            vehicle_number_raw = (
                data.get("vehicleNumber")
                or data.get("ambulance_no")
                or data.get("ambulanceNumber")
            )
            fcm_token = data.get("token") or data.get("fcm_token")

            vehicle_number = normalize_vehicle_number(vehicle_number_raw)

            if not vehicle_number or not fcm_token:
                await websocket.close(code=1008)
                return

            await redis_client.set(f"fcm_token:{vehicle_number}", fcm_token)
            logger.info(
                f"Level-1 MDT registered & SAVED IN REDIS: user={user_id}, "
                f"raw={vehicle_number_raw}, normalized={vehicle_number}"
            )

        except asyncio.TimeoutError:
            await websocket.close(code=1008)
            return
        except WebSocketDisconnect:
            return
        except Exception as e:
            logger.exception(f"Level-1 registration failed: {e}")
            try:
                await websocket.close(code=1011)
            except Exception:
                pass
            return

    try:
        await send_current_escalations(
            websocket,
            requested_level=requested_level,
            vehicle_filter=vehicle_number,
            fcm_token=None,
            district_filter=district_filter 
        )

        async def drain_loop():
            from collections import deque
            
            last_refresh_time = 0
            notified_alert_ids = deque(maxlen=50)
            last_sent_signature = None 

            while True:
                payload = await queue.get()
                msg_type = payload.get("type")

                allowed_types = [
                    "ESCALATION_REFRESH", "ALL_ALERTS", "new_escalation_alert",
                    "escalation_level_changed", "escalation_closed", "current_escalation",
                ]

                if msg_type not in allowed_types:
                    continue

                while not queue.empty():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break

                now = time.time()
                throttle_time = 0.5 if requested_level == 1 else 1
                if now - last_refresh_time < throttle_time:
                    continue
                last_refresh_time = now

                try:
                    if not vehicle_number and not district_filter:
                        cache_key = f"esc_payloads_{requested_level}"
                        if cache_key in _payload_cache and time.time() < _payload_cache[cache_key]["expiry"]:
                            cached = _payload_cache[cache_key]
                            current_signature = cached.get("signature")
                            
                            if current_signature == last_sent_signature:
                                continue
                            last_sent_signature = current_signature
                            
                            json_str = cached.get("json_str")
                            if json_str:
                                try:
                                    await websocket.send_text(json_str)
                                except Exception:
                                    manager.disconnect(websocket)
                                    break
                                continue

                    payloads = await build_all_escalation_payloads(requested_level)

                    if district_filter:
                        payloads = filter_payloads_by_district(payloads, district_filter)

                    if requested_level == 1 and vehicle_number:
                        filtered = []
                        for p in payloads:
                            amb_raw = p.get("ambulance_no") or p.get("amb_no") or p.get("vehicleNumber")
                            amb_normalized = normalize_vehicle_number(amb_raw)
                            if amb_normalized == vehicle_number:
                                filtered.append(p)
                        payloads = filtered

                    current_signature = set()
                    for p in payloads:
                        uid = str(p.get("group_key") or p.get("call_id") or p.get("alert_id") or p.get("incident_id"))
                        lvl = p.get("current_level")
                        is_cl = p.get("is_closed")
                        current_signature.add(f"{uid}_{lvl}_{is_cl}")
                    
                    if current_signature == last_sent_signature:
                        continue
                    last_sent_signature = current_signature

                    if requested_level == 1 and fcm_token and len(payloads) > 0:
                        for p in payloads:
                            unique_id = str(p.get("alert_id") or p.get("call_id") or p.get("incident_id") or "")
                            if unique_id and unique_id not in notified_alert_ids:
                                logger.info(f"🚀 Triggering FCM from WS loop for ID={unique_id}")
                                await send_fcm_push(
                                    token=fcm_token,
                                    title=f"Ambulance {vehicle_number_raw} - New Alert",
                                    body=f"Alert: {p.get('alert_type', 'Escalation')}",
                                    data={"alert_id": unique_id, "type": "Late"}
                                )
                                notified_alert_ids.append(unique_id)

                    await manager.safe_send(websocket, {
                        "type": "INITIAL_LOAD",
                        "count": len(payloads),
                        "data": payloads,
                        "vehicle_filter": vehicle_number if requested_level == 1 else None,
                        "district_filter": district_filter,
                    })
                except Exception as e:
                    logger.error(f"drain_loop refresh failed: {e}")

        async def keep_alive_loop():
            while True:
                try:
                    await websocket.receive_text()
                except WebSocketDisconnect:
                    break
                except Exception:
                    break

        sender   = asyncio.create_task(drain_loop())
        receiver = asyncio.create_task(keep_alive_loop())

        done, pending = await asyncio.wait(
            [sender, receiver], return_when=asyncio.FIRST_COMPLETED
        )
        for t in pending:
            t.cancel()
        for t in done:
            if t.exception():
                logger.exception(f"WS task FAILED: {t.exception()}")

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.exception(f"websocket_escalate_alerts FAILED: {e}")
    finally:
        manager.disconnect(websocket)


async def send_current_escalations(
    websocket: WebSocket,
    requested_level: int = None,
    vehicle_filter: str = None,
    fcm_token: str = None,
    district_filter: str = None
):
    try:
        if not vehicle_filter and not district_filter:
            cache_key = f"esc_payloads_{requested_level}"
            if cache_key in _payload_cache and time.time() < _payload_cache[cache_key]["expiry"]:
                json_str = _payload_cache[cache_key].get("json_str")
                if json_str:
                    try:
                        await websocket.send_text(json_str)
                    except Exception:
                        pass
                    return

        payloads = await build_all_escalation_payloads(requested_level)

        if district_filter:
            payloads = filter_payloads_by_district(payloads, district_filter)

        if vehicle_filter:
            normalized_filter = normalize_vehicle_number(vehicle_filter)
            filtered = []
            for p in payloads:
                amb_raw = p.get("ambulance_no") or p.get("amb_no") or p.get("vehicleNumber")
                amb_normalized = normalize_vehicle_number(amb_raw)
                if amb_normalized == normalized_filter:
                    filtered.append(p)
            payloads = filtered

        await websocket.send_json({
            "type": "INITIAL_LOAD",
            "count": len(payloads),
            "data": payloads,
            "vehicle_filter": vehicle_filter,
            "district_filter": district_filter,
        })

    except Exception as e:
        logger.exception(f"send_current_escalations FAILED: {e}")

async def init_escalation_levels_for_today():
    try:
        central_rows = await database2.fetch_all(
            """
            SELECT alert_id, created_date, escalate_status, alert_type
            FROM public.central_alerts
            WHERE created_date::date = CURRENT_DATE
            AND is_deleted = false
            """
        )

        central_init = 0
        for row in central_rows:
            call_id = str(row["alert_id"])
            if not call_id or call_id == "0":
                continue

            key = f"{ESC_LEVEL_REDIS_PREFIX}{call_id}"
            exists = await redis_client.get(key)

            if exists is None:
                elapsed = elapsed_minutes_since(row["created_date"])
                level = get_level_for_elapsed_minutes(elapsed)
                level = min(level, 7)
                
                # NEW: MDT_NOT_LOGGED_IN alert hamesha DM (Level 2) se shuru hoga
                if row["alert_type"] == "MDT_NOT_LOGGED_IN" and level < 2:
                    level = 2
                
                if await is_closed(call_id) or str(row["escalate_status"]) == "2":
                    level = 1
                    await set_escalation_level(call_id, level)
                    await update_escalation_flow(call_id=0, alert_id=call_id, level=1, event_type="NEW_ALERT", generated_at=row["created_date"])
                    await update_escalation_flow(call_id=0, alert_id=call_id, level=1, event_type="ACTION_TAKEN", action_by="System Init", action_remark="Auto Closed")
                else:
                    await set_escalation_level(call_id, level)
                    await update_escalation_flow(call_id=0, alert_id=call_id, level=level, event_type="NEW_ALERT", generated_at=row["created_date"])
                    if level > 1:
                        await update_escalation_flow(call_id=0, alert_id=call_id, level=level, event_type="LEVEL_BUMP", generated_at=row["created_date"])
                central_init += 1

        denial_rows = await database2.fetch_all(
            """
            SELECT DISTINCT ON (call_id) call_id, added_date, escalate_status
            FROM public.denial_escalation_master
            WHERE added_date::date = CURRENT_DATE
            ORDER BY call_id, added_date DESC
            """
        )

        denial_init = 0
        for row in denial_rows:
            call_id = str(row["call_id"])
            if not call_id or call_id == "0":
                continue

            key = f"{ESC_LEVEL_REDIS_PREFIX}{call_id}"
            exists = await redis_client.get(key)

            if exists is None:
                elapsed = elapsed_minutes_since(row["added_date"])
                level = get_level_for_elapsed_minutes(elapsed)
                if level < 2: level = 2
                level = min(level, 7)
                
                if await is_closed(call_id) or str(row["escalate_status"]) == "2":
                    level = 2
                    await set_escalation_level(call_id, level)
                    await update_escalation_flow(call_id=call_id, alert_id=0, level=2, event_type="NEW_ALERT", generated_at=row["added_date"])
                    await update_escalation_flow(call_id=call_id, alert_id=0, level=2, event_type="ACTION_TAKEN", action_by="System Init", action_remark="Auto Closed")
                else:
                    await set_escalation_level(call_id, level)
                    await update_escalation_flow(call_id=call_id, alert_id=0, level=level, event_type="NEW_ALERT", generated_at=row["added_date"])
                    if level > 2:
                        await update_escalation_flow(call_id=call_id, alert_id=0, level=level, event_type="LEVEL_BUMP", generated_at=row["added_date"])
                denial_init += 1

        if central_init > 0 or denial_init > 0:
            logger.info(
                f"INIT ESCALATION: initialized {central_init} central + "
                f"{denial_init} denial Redis keys (total {central_init + denial_init})"
            )

    except Exception as e:
        logger.error(f"init_escalation_levels_for_today failed: {e}")

async def escalation_level_bump_watcher():
    logger.info("Escalation Level Bump Watcher STARTED")

    cursor = 0
    last_init_time = 0

    while True:
        try:
            if not await try_acquire_bump_leadership():
                await asyncio.sleep(10)
                continue

            now = time.time()
            if now - last_init_time > 300:
                await init_escalation_levels_for_today()
                last_init_time = now

            cursor, keys = await redis_client.scan(
                cursor=cursor,
                match=f"{ESC_LEVEL_REDIS_PREFIX}*",
                count=100,
            )

            for key in keys:
                if isinstance(key, bytes):
                    key = key.decode()
                call_id = key.replace(ESC_LEVEL_REDIS_PREFIX, "")

                if await is_closed(call_id) or await is_action_taken(call_id):
                    await redis_client.delete(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}")
                    await redis_client.delete(f"{ESC_ESCALATED_AT_PREFIX}{call_id}")
                    continue

                raw_level = await redis_client.get(key)
                val = raw_level if isinstance(raw_level, str) else (raw_level.decode() if raw_level else None)
                current_level = to_int(val)
                if current_level is None:
                    continue

                if current_level >= 7:
                    continue

                d = await fetch_denial_record(call_id)
                is_denial_rec = True

                if not d:
                    is_denial_rec = False
                    central_row = await database2.fetch_one(
                        """SELECT * FROM public.central_alerts 
                          WHERE CAST(alert_id AS text) = :id
                          ORDER BY created_date DESC LIMIT 1""",
                          {"id": str(call_id)}
                    )
                    if not central_row:
                        await redis_client.delete(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}")
                        await redis_client.delete(f"{ESC_ESCALATED_AT_PREFIX}{call_id}")
                        logger.warning(f"STALE KEY CLEANUP: call_id={call_id} (no DB record found)")
                        continue
                    d = serialize_row(central_row)

                check_date = d.get("added_date") if is_denial_rec else d.get("created_date")
                if not check_date:
                    continue

                elapsed = elapsed_minutes_since(check_date)

                time_based_level = get_level_for_elapsed_minutes(elapsed)
                if is_denial_rec and time_based_level < 2:
                    time_based_level = 2
                    
                # NEW: MDT_NOT_LOGGED_IN alert hamesha DM (Level 2) se shuru hoga (bina wait kiye)
                if not is_denial_rec and d.get("alert_type") == "MDT_NOT_LOGGED_IN" and time_based_level < 2:
                    time_based_level = 2

                time_based_level = min(time_based_level, 7)

                if time_based_level <= current_level:
                    continue

                new_level = time_based_level

                if await is_closed(call_id) or await is_action_taken(call_id):
                    await redis_client.delete(f"{ESC_LEVEL_REDIS_PREFIX}{call_id}")
                    await redis_client.delete(f"{ESC_ESCALATED_AT_PREFIX}{call_id}")
                    continue

                await set_escalation_level(call_id, new_level)

                if is_denial_rec:
                    payload = await build_escalation_payload(
                        call_id=call_id,
                        denial_record=d,
                        current_level=new_level,
                        event_type="escalation_level_changed",
                        extra={
                            "previous_level": current_level,
                            "previous_role":  LEVEL_INFO_CENTRAL[current_level]["role"],
                            "jumped_levels":  new_level - current_level,
                            "elapsed_minutes": elapsed,
                        },
                    )
                else:
                    payload = await build_escalation_payload(
                        call_id=call_id,
                        denial_record={},
                        central_alerts_data=[d],
                        current_level=new_level,
                        event_type="escalation_level_changed",
                        extra={
                            "previous_level": current_level,
                            "previous_role":  LEVEL_INFO_CENTRAL[current_level]["role"],
                            "jumped_levels":  new_level - current_level,
                            "elapsed_minutes": elapsed,
                        },
                    )

                manager.broadcast(payload)

                logger.info(
                    f"LEVEL BUMP: call_id={call_id} "
                    f"{LEVEL_INFO_CENTRAL[current_level]['role']} -> "
                    f"{LEVEL_INFO_CENTRAL[new_level]['role']} "
                    f"(elapsed={elapsed} min, jumped {new_level - current_level} level(s))"
                )

                await update_escalation_flow(
                    call_id=0 if not is_denial_rec else call_id,  
                    alert_id=0 if is_denial_rec else str(d.get("alert_id")),
                    level=new_level,
                    event_type="LEVEL_BUMP",
                    generated_at=check_date
                )

            if cursor == 0:
                await asyncio.sleep(60)
            else:
                await asyncio.sleep(1)

        except Exception as e:
            logger.exception(f"level_bump_watcher error: {e}")
            await asyncio.sleep(10)


async def audit_table_reconciliation_worker():
    logger.info("Audit Table Reconciliation Worker STARTED")

    while True:
        try:
            if not await try_acquire_worker_leadership(RECON_WORKER_LOCK_KEY):
                await asyncio.sleep(30)
                continue

            central_rows = await database2.fetch_all(
                """
                SELECT alert_id, created_date, escalate_status 
                FROM public.central_alerts 
                WHERE created_date::date = CURRENT_DATE AND is_deleted = false
                """
            )
            
            denial_rows = await database2.fetch_all(
                """
                SELECT DISTINCT ON (call_id) call_id, added_date, escalate_status
                FROM public.denial_escalation_master
                WHERE added_date::date = CURRENT_DATE
                ORDER BY call_id, added_date DESC
                """
            )

            audit_rows = await database2.fetch_all(
                """
                SELECT alert_id, call_id, level, is_closed 
                FROM alert_escalation_flow 
                WHERE (alert_id IS NOT NULL AND alert_id != 0) 
                   OR (call_id IS NOT NULL AND call_id != 0)
                """
            )
            
            audit_map = {}
            for r in audit_rows:
                d = dict(r)
                key = str(d.get("alert_id") or d.get("call_id"))
                if key and key != "0":
                    audit_map[key] = d

            for row in central_rows:
                call_id = str(row["alert_id"])
                if not call_id or call_id == "0": continue
                
                audit_rec = audit_map.get(call_id)
                if not audit_rec: continue
                
                elapsed = elapsed_minutes_since(row["created_date"])
                expected_level = min(get_level_for_elapsed_minutes(elapsed), 7)
                
                is_cl = await is_closed(call_id) or str(row["escalate_status"]) == "2"
                
                if is_cl:
                    if int(audit_rec.get("is_closed", 0)) == 0:
                        await update_escalation_flow(call_id=0, alert_id=call_id, level=int(audit_rec.get("level", 1)), event_type="ACTION_TAKEN", action_by="Reconciliation", action_remark="Auto Closed")
                elif expected_level > int(audit_rec.get("level", 0)):
                    await update_escalation_flow(call_id=0, alert_id=call_id, level=expected_level, event_type="LEVEL_BUMP", generated_at=row["created_date"])
                    
            for row in denial_rows:
                call_id = str(row["call_id"])
                if not call_id or call_id == "0": continue
                
                audit_rec = audit_map.get(call_id)
                if not audit_rec: continue
                
                elapsed = elapsed_minutes_since(row["added_date"])
                expected_level = min(get_level_for_elapsed_minutes(elapsed), 7)
                if expected_level < 2: expected_level = 2
                
                is_cl = await is_closed(call_id) or str(row["escalate_status"]) == "2"
                
                if is_cl:
                    if int(audit_rec.get("is_closed", 0)) == 0:
                        await update_escalation_flow(call_id=call_id, alert_id=0, level=int(audit_rec.get("level", 2)), event_type="ACTION_TAKEN", action_by="Reconciliation", action_remark="Auto Closed")
                elif expected_level > int(audit_rec.get("level", 0)):
                    await update_escalation_flow(call_id=call_id, alert_id=0, level=expected_level, event_type="LEVEL_BUMP", generated_at=row["added_date"])

        except Exception as e:
            logger.error(f"Audit Reconciliation Error: {e}")
            
        await asyncio.sleep(120)


async def broadcast_new_escalation(call_id: str, denial_record: dict):
    try:
        if await is_closed(call_id):
            return

        elapsed = elapsed_minutes_since(denial_record.get("added_date"))
        current_level = get_level_for_elapsed_minutes(elapsed)
        if current_level < 2:
            current_level = 2
        current_level = min(current_level, 7)
        
        await set_escalation_level(call_id, current_level)

        payload = await build_escalation_payload(
            call_id=call_id,
            denial_record=denial_record,
            current_level=current_level,
            event_type="new_escalation_alert",
        )
        manager.broadcast(payload)

        logger.info(
            f"NEW ESCALATION: call_id={call_id}, "
            f"level={current_level} ({LEVEL_INFO_CENTRAL[current_level]['role']})"
        )

        await update_escalation_flow(
            call_id=call_id,
            alert_id=0, 
            level=current_level,
            event_type="NEW_ALERT",
            generated_at=denial_record.get("added_date")
        )

    except Exception as e:
        logger.exception(f"broadcast_new_escalation FAILED: {e}")

async def broadcast_new_central_alert(central_alert_row: dict):
    try:
        call_id = str(central_alert_row.get("alert_id") or "")
        if not call_id or call_id == "0":
            return

        if await is_closed(call_id):
            return

        alerts_with_sla = await attach_sla_info_to_alerts([central_alert_row])
        if alerts_with_sla:
            central_alert_row = alerts_with_sla[0]

        elapsed = elapsed_minutes_since(central_alert_row.get("created_date"))
        current_level = get_level_for_elapsed_minutes(elapsed)
        current_level = min(current_level, 7)
        
        # NEW: MDT_NOT_LOGGED_IN alert hamesha DM (Level 2) se shuru hoga (bina wait kiye)
        if central_alert_row.get("alert_type") == "MDT_NOT_LOGGED_IN" and current_level < 2:
            current_level = 2
        
        await set_escalation_level(call_id, current_level)

        payload = await build_escalation_payload(
            call_id=call_id,
            denial_record={},
            central_alerts_data=[central_alert_row],
            current_level=current_level,
            event_type="new_escalation_alert",
        )
        manager.broadcast(payload)

        logger.info(
            f"NEW CENTRAL ALERT BROADCAST: alert_id={call_id}, "
            f"ambulance={central_alert_row.get('ambulance_no')}, "
            f"level={current_level} ({LEVEL_INFO_CENTRAL[current_level]['role']})"
        )

        amb_raw = central_alert_row.get("ambulance_no")
        if amb_raw:
            amb_normalized = normalize_vehicle_number(amb_raw)
            token = await redis_client.get(f"fcm_token:{amb_normalized}")
            
            if token:
                logger.info(f"🚀 Triggering FCM from worker for amb={amb_normalized}")
                await send_fcm_push(
                    token=token,
                    title=f"Ambulance {amb_raw} - New Alert",
                    body=f"Alert: {central_alert_row.get('alert_type', 'Escalation')}",
                    data={
                        "alert_id": str(call_id),
                        "type": "Late",
                    },
                    vehicle_number=amb_normalized  
                )
            else:
                logger.info(f"SKIP FCM: No token found in Redis for amb={amb_normalized}")

        await update_escalation_flow(
            call_id=0,
            alert_id=str(central_alert_row.get("alert_id")),
            level=current_level,
            event_type="NEW_ALERT",
            generated_at=central_alert_row.get("created_date")
        )

    except Exception as e:
        logger.exception(f"broadcast_new_central_alert FAILED: {e}")


class TakeActionRequest(BaseModel):
    call_id: Optional[Union[str, int]] = None
    alert_id: Optional[Union[str, int]] = None
    action_by: Optional[str] = "unknown"
    action_by_role: Optional[str] = None
    action_remark: Optional[str] = ""
    action_type: Optional[str] = "acknowledge"


@app.get("/api/test-fcm")
async def test_fcm_push(
    token: str = Query(..., description="FCM device token"),
    title: str = Query("Test Alert", description="Notification title"),
    body: str = Query("This is a test notification", description="Notification body")
):
    logger.info(f"TEST FCM: manual test requested for token={token[:20]}...")

    await send_fcm_push(
        token=token,
        title=title,
        body=body,
        data={"test": "true", "timestamp": str(datetime.now(ist).isoformat())}
    )

    return {
        "status": "sent",
        "message": "Check server logs for FCM response (✅ SUCCESS or ❌ ERROR)",
        "token_preview": f"{token[:20]}...",
        "title": title,
        "body": body
    }


@app.post("/api/escalation/take_action/{level}")
async def take_escalation_action(level: int, payload: TakeActionRequest):
    try:
        if level < 1 or level > 7:
            return {
                "status": "error",
                "message": f"Invalid level: {level}. Must be 1-7.",
                "valid_levels": {
                    1: "MDT", 2: "DM", 3: "ZM", 4: "OM",
                    5: "SH", 6: "COO", 7: "CBO"
                }
            }

        action_by_level = level
        action_by_role  = LEVEL_INFO_CENTRAL[level]["role"]

        raw_id = payload.call_id if payload.call_id is not None else payload.alert_id
        
        payload_id = str(raw_id).strip() if raw_id is not None else ""
        
        action_by         = payload.action_by if payload.action_by else "unknown"
        action_remark     = payload.action_remark if payload.action_remark else ""
        action_type       = payload.action_type if payload.action_type else "acknowledge"

        if payload.action_by_role:
            action_by_role = payload.action_by_role

        logger.info(f"🚀 TAKE ACTION API CALLED. Received ID: '{payload_id}'")

        if not payload_id or payload_id.lower() == "none":
            return {"status": "error", "message": "call_id or alert_id is required"}

        is_already_closed = await is_closed(payload_id)
        logger.info(f"🔍 Checking is_closed for ID '{payload_id}': {is_already_closed}")
        
        if is_already_closed:
            logger.warning(f"❌ BLOCKED: Incident {payload_id} is already closed in Redis.")
            return {"status": "error", "message": "Incident already closed"}

        action_details = await mark_action_taken(
            call_id=payload_id,
            action_by=action_by,
            action_by_role=action_by_role,
            action_by_level=action_by_level,
            action_remark=action_remark,
            action_type=action_type,
        )

        try:
            db_id = int(payload_id)
        except ValueError:
            db_id = payload_id

        central_record = await database2.fetch_one(
            "SELECT alert_id FROM public.central_alerts WHERE alert_id = :id",
            {"id": db_id}
        )

        if central_record:
            try:
                await database2.execute(
                    """
                    UPDATE public.central_alerts
                    SET escalate_status = '2',
                        escalated_deny_remark = :remark,
                        escalated_by = :action_by,
                        escalated_date = NOW(),
                        updated_date = NOW()
                    WHERE alert_id = :alert_id
                    """,
                    {
                        "remark": action_remark,
                        "action_by": action_by,
                        "alert_id": db_id,
                    },
                )
                logger.info(f"✅ CENTRAL TABLE UPDATED: alert_id={payload_id}, status=2")
            except Exception as db_err:
                logger.exception(f"Central DB update failed: {db_err}")
        else:
            try:
                await database2.execute(
                    """
                    UPDATE public.denial_escalation_master
                    SET escalate_status = '2',
                        remark = :remark
                    WHERE call_id = :call_id
                    """,
                    {
                        "remark": action_remark,
                        "call_id": str(db_id),
                    },
                )
                logger.info(f"✅ DENIAL TABLE UPDATED: call_id={payload_id}, status=2")
            except Exception as db_err:
                logger.exception(f"Denial DB update failed: {db_err}")

        denial_record_payload = await fetch_denial_record(payload_id)
        broadcast_payload = await build_escalation_payload(
            call_id=payload_id,
            denial_record=denial_record_payload,
            current_level=action_by_level,
            event_type="escalation_closed",
            extra={
                "action_by":         action_by,
                "action_by_role":    action_by_role,
                "action_by_level":   action_by_level,
                "action_remark":     action_remark,
                "action_type":       action_type,
                "action_taken_at":   action_details["action_taken_at"],
                "closed":            True,
            },
        )
        manager.broadcast(broadcast_payload)

        logger.info(
            f"ACTION TAKEN → INCIDENT CLOSED: id={payload_id}, "
            f"by={action_by_role} (level {action_by_level}), remark={action_remark}"
        )

        await update_escalation_flow(
            call_id=payload_id,
            alert_id=payload_id, 
            level=action_by_level,
            event_type="ACTION_TAKEN",
            action_by=action_by,
            action_remark=action_remark
        )

        return {
            "data": {
                "status": "success",
                "message": "Action taken, incident closed successfully.",
                "action_details": action_details,
            }
        }

    except Exception as e:
        logger.exception(f"take_escalation_action FAILED: {e}")
        return {"status": "error", "message": str(e)}


@app.get("/api/mdt/alerts")
async def get_mdt_alerts_by_ambulance(ambulance_no: str = Query(..., description="Ambulance Number")):
    try:
        normalized_amb = normalize_vehicle_number(ambulance_no)
        
        query = """
            SELECT * FROM public.central_alerts
            WHERE UPPER(
                REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(ambulance_no, ' ', ''), '-', ''), '.', ''), '_', ''), '/', '')
            ) = :amb
            ORDER BY created_date DESC
            LIMIT 10
        """
        
        rows = await database2.fetch_all(query, {"amb": normalized_amb})
        
        if not rows:
            return {
                "data": [],
                "vehicle_filter": normalized_amb
            }

        alerts = [serialize_row(r) for r in rows]
        alerts = await attach_sla_info_to_alerts(alerts)
        
        alert_ids = [str(a.get("alert_id") or "") for a in alerts if a.get("alert_id")]
        closed_map = {}
        if alert_ids:
            closed_keys = [f"{ESC_CLOSED_PREFIX}{id}" for id in alert_ids]
            closed_vals = await redis_client.mget(closed_keys)
            closed_map = {alert_ids[i]: closed_vals[i] for i in range(len(alert_ids))}
        
        response_data = []
        for alert in alerts:
            call_id = str(alert.get("alert_id") or "")
            check_date = alert.get("created_date")
            
            if alert.get("escalated_deny_remark") is None:
                alert["escalated_deny_remark"] = "Escalated to higher department/authority"
            
            if alert.get("sla_threshold_seconds") is not None:
                alert["sla_threshold_human"] = format_seconds_human(alert.get("sla_threshold_seconds"))
            
            is_closed_flag = bool(closed_map.get(call_id))
            
            if is_closed_flag:
                current_level = 1
            else:
                elapsed = elapsed_minutes_since(check_date)
                current_level = get_level_for_elapsed_minutes(elapsed)
                
            alert["current_level"] = current_level
            alert["current_role"] = LEVEL_INFO_CENTRAL.get(current_level, {}).get("role", "MDT")
            alert["is_closed"] = is_closed_flag
            alert["able_to_action"] = (current_level == 1 and not is_closed_flag)
            
            if alert.get("alert_type"):
                alert["alert_type"] = alert["alert_type"].replace("_", " ")
            if alert.get("remark"):
                alert["remark"] = alert["remark"].replace("_", " ")
                
            for d_key in ["created_date", "updated_date", "inc_datetime", "escalated_date", "cancel_date"]:
                d_val = alert.get(d_key)
                if d_val and isinstance(d_val, str) and "T" in d_val:
                    try:
                        alert[d_key] = d_val.replace("T", " ").split(".")[0]
                    except:
                        pass
            
            response_data.append(alert)
            
        return {
            "data": response_data,
            "vehicle_filter": normalized_amb
        }

    except Exception as e:
        logger.exception(f"get_mdt_alerts_by_ambulance FAILED: {e}")
        return {"status": "error", "message": str(e)}


@app.get("/api/alerts/all")
async def get_all_alerts(
    filter_type: str = Query("today", enum=["today", "month", "all", "custom"]),
    start_date: Optional[str] = Query(None, description="YYYY-MM-DD (for custom filter)"),
    end_date: Optional[str] = Query(None, description="YYYY-MM-DD (for custom filter)"),
    district: Optional[str] = Query(None, description="Comma separated district names e.g. Bhopal,Indore")
):
    try:
        if filter_type == "custom":
            if not start_date or not end_date:
                return {"status": "error", "message": "start_date and end_date required for custom filter"}
            end_date_obj = (datetime.strptime(end_date, "%Y-%m-%d") + timedelta(days=1)).strftime("%Y-%m-%d")
            central_date_filter = f"c.created_date >= '{start_date}' AND c.created_date < '{end_date_obj}'"
            denial_date_filter = f"d.added_date >= '{start_date}' AND d.added_date < '{end_date_obj}'"
        elif filter_type == "today":
            central_date_filter = "c.created_date::date = CURRENT_DATE"
            denial_date_filter = "d.added_date::date = CURRENT_DATE"
        elif filter_type == "month":
            central_date_filter = "DATE_TRUNC('month', c.created_date) = DATE_TRUNC('month', CURRENT_DATE)"
            denial_date_filter = "DATE_TRUNC('month', d.added_date) = DATE_TRUNC('month', CURRENT_DATE)"
        else: 
            central_date_filter = "1=1"
            denial_date_filter = "1=1"

        central_query = f"""
            SELECT * FROM public.central_alerts c
            WHERE {central_date_filter}
            ORDER BY c.created_date DESC
            LIMIT 5000
        """
        central_rows = await database2.fetch_all(central_query)

        denial_query = f"""
            SELECT id, mysql_id, call_id, amb_no, amb_default_mobile, caller_no,
                   hp_name, challenge_val, meaning, denial_remark,
                   alert_type, added_by, added_date, severity, dst_name, escalate_status
            FROM public.denial_escalation_master d
            WHERE {denial_date_filter}
            ORDER BY d.added_date DESC
            LIMIT 5000
        """
        denial_rows = await database2.fetch_all(denial_query)

        unified_alerts = []
        all_central_records_flat = []

        central_groups_map = {}
        for record in central_rows:
            c = serialize_row(record)
            c["record_source"] = "central"
            c["sort_time"] = c.get("updated_date") or c.get("created_date")
            
            inc_id = str(c.get("incident_id") or "")
            group_key = inc_id if inc_id and inc_id != "0" else f"alert_{c.get('alert_id')}"
            
            if group_key not in central_groups_map:
                central_groups_map[group_key] = {
                    "incident_id": inc_id if inc_id and inc_id != "0" else None,
                    "group_key": group_key,
                    "record_source": "central",
                    "sort_time": c.get("sort_time"),
                    "district": c.get("district"),
                    "division": c.get("division"),
                    "ambulance_no": c.get("ambulance_no"),
                    "records": []
                }
            central_groups_map[group_key]["records"].append(c)
            all_central_records_flat.append(c)
            
            if c.get("sort_time") and (not central_groups_map[group_key].get("sort_time") or c["sort_time"] > central_groups_map[group_key]["sort_time"]):
                central_groups_map[group_key]["sort_time"] = c["sort_time"]
                
        unified_alerts.extend(central_groups_map.values())

        denial_groups_map = {}
        for record in denial_rows:
            d = serialize_row(record)
            cid = d.get("call_id")
            if not cid:
                continue
            d["district"] = d.get("dst_name")
            
            if cid not in denial_groups_map:
                denial_groups_map[cid] = {
                    "call_id": cid,
                    "record_source": "denial",
                    "sort_time": d.get("added_date"),
                    "amb_no": d.get("amb_no"),
                    "district": d.get("district"),
                    "records": []
                }
            denial_groups_map[cid]["records"].append(d)
            
        unified_alerts.extend(denial_groups_map.values())

        unified_alerts.sort(key=lambda x: x.get("sort_time") or "", reverse=True)

        alert_ids = [str(r.get("alert_id")) for r in all_central_records_flat if r.get("alert_id")]
        call_ids = [str(a.get("call_id")) for a in unified_alerts if a.get("record_source") == "denial" and a.get("call_id")]
        
        audit_map = {}
        if alert_ids or call_ids:
            q_parts = []
            if alert_ids:
                q_parts.append(f"alert_id IN ({','.join(alert_ids)})")
            if call_ids:
                q_parts.append(f"call_id IN ({','.join(call_ids)})")
                
            audit_q = f"""
                SELECT alert_id, call_id, action_by, level,
                       pilot_action, dm_action, zm_action, om_action, sh_action, coo_action, cbo_action,
                       pilot_action_datetime, dm_action_datetime, zm_action_datetime, om_action_datetime, sh_action_datetime, coo_action_datetime, cbo_action_datetime
                FROM alert_escalation_flow 
                WHERE {' OR '.join(q_parts)}
            """
            audit_rows = await database2.fetch_all(audit_q)
            
            for row in audit_rows:
                row_d = dict(row)
                key = str(row_d.get("alert_id") or row_d.get("call_id"))
                if key:
                    action_remark = None
                    action_datetime = None
                    
                    for role in ["pilot", "dm", "zm", "om", "sh", "coo", "cbo"]:
                        if row_d.get(f"{role}_action"):
                            action_remark = row_d.get(f"{role}_action")
                            if row_d.get(f"{role}_action_datetime"):
                                action_datetime = row_d.get(f"{role}_action_datetime")
                    
                    audit_map[key] = {
                        "action_by": row_d.get("action_by"),
                        "action_taken_at": action_datetime,
                        "action_remark": action_remark,
                        "last_level": row_d.get("level")
                    }

        if all_central_records_flat:
            await attach_sla_info_to_alerts(all_central_records_flat)

        all_ids = alert_ids + call_ids
        closed_keys = [f"{ESC_CLOSED_PREFIX}{id}" for id in all_ids]
        level_keys = [f"{ESC_LEVEL_REDIS_PREFIX}{id}" for id in all_ids]
        
        closed_map = {}
        level_map = {}
        if all_ids:
            closed_vals, level_vals = await asyncio.gather(
                redis_client.mget(closed_keys),
                redis_client.mget(level_keys)
            )
            closed_map = {all_ids[i]: closed_vals[i] for i in range(len(all_ids))}
            level_map = {all_ids[i]: level_vals[i] for i in range(len(all_ids))}

        response_data = []
        
        FIELDS_TO_LIFT = [
            "system_type", "inc_latitude", "inc_longitude", "amb_lat", "amb_long", 
            "inc_datetime", "pilot_name", "pilot_mobile", "paramedic_name", "paramedic_mobile", 
            "amb_area", "amb_area_type", "call_type", "acknowledge_time", "start_time", 
            "scene_time", "handover_time", "back_to_base_time"
        ]

        for alert in unified_alerts:
            
            if alert.get("record_source") == "central":
                max_level = 1
                any_closed = False
                action_details_group = None
                
                for rec in alert.get("records", []):
                    rec_id = str(rec.get("alert_id") or "")
                    if not rec_id or rec_id == "0":
                        continue
                        
                    closed_json = closed_map.get(rec_id)
                    audit_info = audit_map.get(rec_id, {})
                    
                    if str(rec.get("escalate_status")) == "2" or closed_json:
                        rec["action_taken"] = True
                        rec["is_closed"] = True
                        any_closed = True
                        
                        if closed_json:
                            try:
                                action_details_group = json.loads(closed_json)
                                lvl = to_int(action_details_group.get("action_by_level")) or 1
                            except:
                                lvl = to_int(audit_info.get("last_level")) or 1
                        else:
                            lvl = to_int(audit_info.get("last_level")) or 1
                    else:
                        rec["action_taken"] = False
                        rec["is_closed"] = False
                        lvl = to_int(level_map.get(rec_id))
                        if lvl is None:
                            min_lvl = 2 if rec.get("alert_type") == "MDT_NOT_LOGGED_IN" else 1
                            lvl = await get_or_init_escalation_level(rec_id, rec.get("sort_time"), is_denial=False, min_level=min_lvl)

                    if lvl > max_level:
                        max_level = lvl

                    rec["action_by"] = audit_info.get("action_by") or rec.get("escalated_by")
                    rec["action_taken_at"] = audit_info.get("action_taken_at") or rec.get("escalated_date")
                    rec["action_remark"] = audit_info.get("action_remark") or rec.get("escalated_deny_remark")
                    
                    level_info_rec = get_level_info_for_level(lvl)
                    rec["current_level"] = lvl
                    rec["current_role"] = level_info_rec["role"]
                    rec["current_level_minutes"] = level_info_rec["minutes"]
                    rec["severity"] = SEVERITY_BY_LEVEL.get(lvl, "LOW")

                    a_type = rec.get("alert_type", "")
                    def get_valid_dt_str(val):
                        if not val or str(val) == '0000-00-00 00:00:00' or str(val) == 'None': return None
                        if isinstance(val, datetime): return val.strftime("%Y-%m-%d %H:%M:%S")
                        return str(val)
                    
                    if a_type == "ACK_DELAY":
                        dt = get_valid_dt_str(rec.get("acknowledge_time"))
                        rec["closing_status"] = f"Acknowledged at {dt}" if dt else "Acknowledge still pending"
                    elif a_type == "START_DELAY":
                        dt = get_valid_dt_str(rec.get("start_time"))
                        rec["closing_status"] = f"Started from base at {dt}" if dt else "Start from base still pending"
                    elif a_type == "AT_SCENE_DELAY":
                        dt = get_valid_dt_str(rec.get("scene_time"))
                        rec["closing_status"] = f"At scene at {dt}" if dt else "At scene still pending"
                    elif a_type == "BACK_TO_BASE_DELAY":
                        dt = get_valid_dt_str(rec.get("back_to_base_time"))
                        rec["closing_status"] = f"Back to base at {dt}" if dt else "Back to base still pending"
                    elif a_type == "MDT_NOT_LOGGED_IN":
                        rec["closing_status"] = "MDT not logged in"
                    else:
                        rec["closing_status"] = "N/A"

                    if rec.get("alert_type"):
                        rec["alert_type"] = rec["alert_type"].replace("_", " ")
                    if rec.get("remark"):
                        rec["remark"] = rec["remark"].replace("_", " ")
                    for d_key in ["created_date", "updated_date", "inc_datetime", "escalated_date", "cancel_date"]:
                        d_val = rec.get(d_key)
                        if d_val and isinstance(d_val, str) and "T" in d_val:
                            try: rec[d_key] = d_val.replace("T", " ").split(".")[0]
                            except: pass

                if alert.get("records"):
                    first_rec = alert["records"][0]
                    for field in FIELDS_TO_LIFT:
                        if field in first_rec:
                            val = first_rec.get(field)
                            if isinstance(val, datetime):
                                val = val.strftime("%Y-%m-%d %H:%M:%S")
                            alert[field] = val
                            for rec in alert["records"]:
                                rec.pop(field, None)

                alert["is_closed"] = any_closed
                alert["action_taken"] = any_closed
                if action_details_group:
                    alert["action_details"] = action_details_group

                level_info_group = get_level_info_for_level(max_level)
                alert["current_level"] = max_level
                alert["current_role"] = level_info_group["role"]
                alert["current_level_minutes"] = level_info_group["minutes"]
                alert["severity"] = SEVERITY_BY_LEVEL.get(max_level, "LOW")
                alert["escalated_to_role"] = level_info_group["role"]
                
                if alert.get("sort_time") and isinstance(alert.get("sort_time"), str) and "T" in alert.get("sort_time"):
                    try: alert["sort_time"] = alert["sort_time"].replace("T", " ").split(".")[0]
                    except: pass

                response_data.append(alert)

            else:
                call_id = str(alert.get("call_id") or "")
                if not call_id or call_id == "0":
                    continue

                closed_json = closed_map.get(call_id)
                audit_info = audit_map.get(call_id, {})
                
                if str(alert.get("escalate_status")) == "2" or closed_json:
                    alert["action_taken"] = True
                    alert["is_closed"] = True
                    if closed_json:
                        try:
                            alert["action_details"] = json.loads(closed_json)
                            current_level = to_int(alert["action_details"].get("action_by_level")) or 2
                        except:
                            current_level = to_int(audit_info.get("last_level")) or 2
                    else:
                        current_level = to_int(audit_info.get("last_level")) or 2
                else:
                    alert["action_taken"] = False
                    alert["is_closed"] = False
                    current_level = to_int(level_map.get(call_id))
                    if current_level is None:
                        current_level = await get_or_init_escalation_level(call_id, alert.get("sort_time"), is_denial=True)

                alert["action_by"] = audit_info.get("action_by") or alert.get("escalated_by")
                alert["action_taken_at"] = audit_info.get("action_taken_at") or alert.get("escalated_date")
                alert["action_remark"] = audit_info.get("action_remark") or alert.get("escalated_deny_remark")

                level_info = get_level_info_for_level(current_level)
                alert["current_level"] = current_level
                alert["current_role"] = level_info["role"]
                alert["current_level_minutes"] = level_info["minutes"]
                alert["severity"] = SEVERITY_BY_LEVEL.get(current_level, "LOW")
                alert["escalated_to_role"] = level_info["role"]

                for rec in alert.get("records", []):
                    if rec.get("alert_type"):
                        rec["alert_type"] = rec["alert_type"].replace("_", " ")
                    if rec.get("added_date") and isinstance(rec.get("added_date"), str) and "T" in rec.get("added_date"):
                        try: rec["added_date"] = rec["added_date"].replace("T", " ").split(".")[0]
                        except: pass

                response_data.append(alert)

        if district:
            response_data = filter_payloads_by_district(response_data, district)

        return {
            "status": "success",
            "count": len(response_data),
            "filter": filter_type,
            "district": district,
            "data": response_data
        }

    except Exception as e:
        logger.exception(f"get_all_alerts FAILED: {e}")
        return {"status": "error", "message": str(e)}


@app.get("/api/fix/audit_table")
async def fix_audit_table():
    try:
        logger.info("🛠️ Starting Audit Table Cleanup & Fix...")
        
        await database2.execute("DELETE FROM alert_escalation_flow WHERE alert_generated_at::date = CURRENT_DATE OR created_at::date = CURRENT_DATE")
        
        central_rows = await database2.fetch_all(
            "SELECT alert_id, created_date, escalate_status FROM public.central_alerts WHERE created_date::date = CURRENT_DATE"
        )
        
        for row in central_rows:
            call_id_str = str(row["alert_id"])
            elapsed = elapsed_minutes_since(row["created_date"])
            level = get_level_for_elapsed_minutes(elapsed)
            
            if await is_closed(call_id_str) or str(row["escalate_status"]) == "2":
                level = 1
                await update_escalation_flow(call_id=0, alert_id=call_id_str, level=1, event_type="NEW_ALERT", generated_at=row["created_date"])
                await update_escalation_flow(call_id=0, alert_id=call_id_str, level=1, event_type="ACTION_TAKEN", action_by="System Cleanup", action_remark="Closed")
            else:
                await update_escalation_flow(call_id=0, alert_id=call_id_str, level=level, event_type="NEW_ALERT", generated_at=row["created_date"])
                if level > 1:
                    await update_escalation_flow(call_id=0, alert_id=call_id_str, level=level, event_type="LEVEL_BUMP", generated_at=row["created_date"])

        denial_rows = await database2.fetch_all(
            "SELECT DISTINCT ON (call_id) call_id, added_date, escalate_status FROM public.denial_escalation_master WHERE added_date::date = CURRENT_DATE ORDER BY call_id, added_date DESC"
        )
        
        for row in denial_rows:
            call_id_str = str(row["call_id"])
            elapsed = elapsed_minutes_since(row["added_date"])
            level = get_level_for_elapsed_minutes(elapsed)
            if level < 2: level = 2
            
            if await is_closed(call_id_str) or str(row["escalate_status"]) == "2":
                level = 2
                await update_escalation_flow(call_id=call_id_str, alert_id=0, level=2, event_type="NEW_ALERT", generated_at=row["added_date"])
                await update_escalation_flow(call_id=call_id_str, alert_id=0, level=2, event_type="ACTION_TAKEN", action_by="System Cleanup", action_remark="Closed")
            else:
                await update_escalation_flow(call_id=call_id_str, alert_id=0, level=level, event_type="NEW_ALERT", generated_at=row["added_date"])
                if level > 2:
                    await update_escalation_flow(call_id=call_id_str, alert_id=0, level=level, event_type="LEVEL_BUMP", generated_at=row["added_date"])

        return {"status": "success", "message": "Audit table cleaned and rebuilt successfully!"}
        
    except Exception as e:
        logger.exception(f"Fix Audit Table FAILED: {e}")
        return {"status": "error", "message": str(e)}


@app.get("/api/maintenance/clear-cache")
async def clear_memory_cache():
    import gc
    global _cache, _cache_expiry, _payload_cache
    
    _cache.clear()
    _cache_expiry.clear()
    _payload_cache.clear()
    
    gc.collect()
    
    logger.info("🧹 In-memory caches cleared and Garbage Collector run successfully.")
    return {"status": "success", "message": "Memory caches cleared. Server is fresh now!"}

################################################################################################

################################################################################################
# ============================================================
# FUEL ALERTS (GPS: etrackpro) - Level + Drain + Escalation bump + WebSocket + Take action
# ============================================================
fuel_logger = logging.getLogger("fuel_alerts")
# fuel_logger.setLevel(logging.INFO)   
fuel_logger.setLevel(logging.WARNING)   # root logger WARNING hai, isliye fuel ke liye alag INFO

FUEL_BASE = "http://etrackpro.in/webservice"
FUEL_PROJECT_ID = 37

FUEL_LEVEL_INTERVAL = 300       # level API: har 5 min
FUEL_DRAIN_INTERVAL = 960       # drain API: har 16 min
FUEL_DRAIN_MIN_GAP = 930        # GPS API limit 15 min (+margin), restart ke baad bhi follow hota hai
FUEL_BUMP_INTERVAL = 60
FUEL_LEVEL_CHUNK = 100          # level API: ek call me itni vehicles
FUEL_DRAIN_CHUNK = 1000         # drain API: ek call me itni (reject kare to 200 kar do)

FUEL_TODAY_ONLY = True       # False = overall (abhi), True = sirf aaj ke alerts (insert + WS)
FUEL_DRAIN_DATE = ""            # "" = aaj ki date. Testing ke liye "16-11-2026" (dd-MM-yyyy)
FUEL_DEBUG = False               # True = har vehicle ki line log me. Baad me False kar dena
FUEL_WS_REQUIRE_TOKEN = False   # True = /ws/fuel_alerts me ?token= zaroori

FUEL_NOT_LOGGED_IN = "MDT not logged in"
FUEL_VIEWS = ("active", "closed", "all")
FUEL_DRAIN_TS_KEY = "fuel_drain_last_call_ts"

# jo vehicles GPS user ki nahi hain: normalized plate -> expiry timestamp
FUEL_INVALID = {}
FUEL_INVALID_TTL = 6 * 3600     # 6 ghante baad dobara try
FUEL_INVALID_REDIS_PREFIX = "fuel_invalid:"


def fuel_is_invalid(plate) -> bool:
    k = normalize_vehicle_number(plate)
    exp = FUEL_INVALID.get(k)
    if exp is None:
        return False
    if exp < time.time():
        FUEL_INVALID.pop(k, None)
        return False
    return True


async def fuel_mark_invalid(keys):
    """Invalid plates local dict + Redis (sab workers/restart ke liye) me save."""
    exp = time.time() + FUEL_INVALID_TTL
    for k in keys:
        FUEL_INVALID[k] = exp
    try:
        pipe = redis_client.pipeline()
        for k in keys:
            pipe.set(f"{FUEL_INVALID_REDIS_PREFIX}{k}", "1", ex=FUEL_INVALID_TTL)
        await pipe.execute()
    except Exception as e:
        fuel_logger.warning(f"fuel_mark_invalid redis save fail: {e}")


async def fuel_sync_invalid():
    """Redis se invalid plates local dict me load karo."""
    try:
        exp = time.time() + FUEL_INVALID_TTL
        async for k in redis_client.scan_iter(match=f"{FUEL_INVALID_REDIS_PREFIX}*", count=500):
            k = k.decode() if isinstance(k, bytes) else k
            plate = k[len(FUEL_INVALID_REDIS_PREFIX):]
            if plate not in FUEL_INVALID:
                FUEL_INVALID[plate] = exp
    except Exception as e:
        fuel_logger.warning(f"fuel_sync_invalid fail: {e}")


FUEL_PILOT_MOBILE_INT = False
_fuel_cols_checked = False
FUEL_REQUIRED_COLS = (
    ["alert_id", "alert_type", "ambulance_no", "severity", "remark", "latitude", "longitude",
     "alert_datetime", "escalate_status", "created_at", "updated_at", "fuel_percentage",
     "drain_liters", "event_time", "location", "division", "district", "level", "status",
     "is_closed", "action_by", "action_remark", "pilot_name", "pilot_mobile"]
    + [f"{p}_{s}" for p in ("dm", "zm", "om", "sh", "coo", "cbo")
       for s in ("send_datetime", "action", "action_datetime")]
)


# ---------------- Helpers ----------------
def fuel_now():
    # timestamp without time zone columns ke liye naive IST
    return datetime.now(ist).replace(tzinfo=None)


def fuel_num(s):
    m = re.search(r"-?\d+(\.\d+)?", str(s))
    return float(m.group()) if m else None


def fuel_extract_percent(can_params):
    # key: "Fuel Tank Level Input or Fuel level", value: "56.80 %"
    for p in can_params or []:
        if isinstance(p, dict):
            for k, v in p.items():
                if "fuel" in str(k).lower() and "level" in str(k).lower():
                    return fuel_num(v)
    return None


def fuel_parse_event_time(s):
    # API format: "16-11-2026 12:17:44 PM"
    for fmt in ("%d-%m-%Y %I:%M:%S %p", "%d-%m-%Y %H:%M:%S"):
        try:
            return datetime.strptime(str(s).strip(), fmt)
        except Exception:
            pass
    return None


def fuel_gps_is_today(gps_time_str):
    try:
        t = datetime.strptime(str(gps_time_str), "%Y-%m-%d %H:%M:%S")
    except Exception:
        return False
    return t.date() == fuel_now().date()


def fuel_level_rule(p):
    if p <= 10:
        return "FUEL_LEVEL_CRITICAL", "CRITICAL", f"Fuel critically low: {p}%"
    if p <= 25:
        return "FUEL_LEVEL_LOW", "HIGH", f"Fuel low: {p}%"
    if p <= 50:
        return "FUEL_LEVEL_NORMAL", "MEDIUM", f"Fuel below normal: {p}%"
    return None


def fuel_mobile_value(m):
    if m is None:
        return None
    digits = re.sub(r"\D", "", str(m))
    if not digits:
        return None
    return int(digits) if FUEL_PILOT_MOBILE_INT else digits


async def fuel_try_lock(lock_key: str, ttl_ms: int) -> bool:
    ok = await redis_client.set(lock_key, _worker_instance_id, nx=True, px=ttl_ms)
    if ok:
        return True
    cur = await redis_client.get(lock_key)
    if isinstance(cur, bytes):
        cur = cur.decode()
    if cur == _worker_instance_id:
        await redis_client.pexpire(lock_key, ttl_ms)
        return True
    return False


async def fuel_check_columns():
    """fuel_alerts ke columns check (missing ho to log me dikhega) + pilot_mobile ka type."""
    global _fuel_cols_checked, FUEL_PILOT_MOBILE_INT
    if _fuel_cols_checked:
        return
    try:
        rows = await database2.fetch_all(
            """SELECT column_name, data_type FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'fuel_alerts'"""
        )
        cols = {r["column_name"]: r["data_type"] for r in rows}
        if not cols:
            fuel_logger.error("❌ public.fuel_alerts table nahi mili")
            return
        missing = [c for c in FUEL_REQUIRED_COLS if c not in cols]
        if missing:
            fuel_logger.error(f"❌ fuel_alerts me ye columns missing hain: {missing}")
        FUEL_PILOT_MOBILE_INT = cols.get("pilot_mobile") in ("integer", "bigint", "smallint", "numeric")
        _fuel_cols_checked = True
        fuel_logger.info(
            f"✅ fuel_alerts columns checked | missing={len(missing)} | "
            f"pilot_mobile type={cols.get('pilot_mobile')}"
        )
    except Exception as e:
        fuel_logger.exception(f"fuel_check_columns failed: {e}")


# ---------------- GPS token + API ----------------
async def get_fuel_gps_token(force_refresh: bool = False):
    global _fuel_auth_token
    if _fuel_auth_token and not force_refresh:
        return _fuel_auth_token
    if not FUEL_GPS_USERNAME or not FUEL_GPS_PASSWORD:
        fuel_logger.error("❌ FUEL_GPS_USERNAME / FUEL_GPS_PASSWORD .env me nahi hain")
        return None
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{FUEL_BASE}?token=generateAccessToken",
                headers={"Content-Type": "application/json"},
                json={"username": FUEL_GPS_USERNAME, "password": FUEL_GPS_PASSWORD}
            )
            if response.status_code != 200:
                fuel_logger.error(f"Fuel GPS token HTTP {response.status_code}: {response.text[:200]}")
                return None
            data = response.json()
            if "data" in data and isinstance(data["data"], dict):
                _fuel_auth_token = data["data"].get("token") or data["data"].get("auth_code")
            else:
                _fuel_auth_token = data.get("auth_code") or data.get("token")
            if not _fuel_auth_token:
                fuel_logger.error(f"Fuel GPS token response me token nahi: {str(data)[:200]}")
            return _fuel_auth_token
    except Exception as e:
        fuel_logger.error(f"Failed to get Fuel GPS token: {e}")
    return None


async def fuel_post(client, url, body, retry_token=True):
    """Returns (data, message). data None ho to message me wajah."""
    global _fuel_auth_token
    token = await get_fuel_gps_token()
    if not token:
        return None, "token not available"

    r = await client.post(
        url, headers={"auth-code": token, "Content-Type": "application/json"}, json=body
    )
    if r.status_code != 200:
        return None, f"HTTP {r.status_code}: {r.text[:150]}"

    data = r.json()
    if data.get("result") == 1:
        return data, ""

    msg = str(data.get("message") or "")
    low = msg.lower()
    if retry_token and "token" in low and ("invalid" in low or "expired" in low):
        _fuel_auth_token = None
        return await fuel_post(client, url, body, retry_token=False)
    return None, msg


async def fuel_post_batch(client, url, vehicles, key, extra, bisect=True, budget=None):
    """
    vehicles ko comma-separated 'key' me bhejta hai.
    API invalid hone par poori list echo karti hai (kaun si invalid hai nahi batati),
    isliye batch ko aadha-aadha karke invalid plates dhundte hain.
    bisect=False: sirf ek call (drain API ke 15 min limit ke liye).
    """
    if budget is None:
        budget = [800]                     # ek chunk ke liye max calls
    vehicles = [v for v in vehicles if not fuel_is_invalid(v)]
    if not vehicles:
        return None, "no vehicles"

    data, msg = await fuel_post(client, url, {key: ",".join(vehicles), **extra})
    if data is not None:
        return data, ""
    if "belong" not in msg.lower():
        return None, msg

    if len(vehicles) == 1:
        await fuel_mark_invalid({normalize_vehicle_number(vehicles[0])})
        fuel_logger.info(f"Fuel: invalid vehicle marked: {vehicles[0]}")
        return None, msg
    if not bisect or budget[0] <= 0:
        return None, msg                   # blacklist NAHI karte
    budget[0] -= 1

    mid = len(vehicles) // 2
    d1, m1 = await fuel_post_batch(client, url, vehicles[:mid], key, extra, bisect, budget)
    d2, m2 = await fuel_post_batch(client, url, vehicles[mid:], key, extra, bisect, budget)
    if d1 is None and d2 is None:
        return None, m1 or m2
    rows = ((d1 or {}).get("data") or []) + ((d2 or {}).get("data") or [])
    return {"result": 1, "data": rows}, ""


# ---------------- Vehicles + division/district (Postgres) ----------------
async def fuel_load_vehicles():
    await fuel_sync_invalid()
    queries = [
        """SELECT a.amb_rto_register_no AS ambulance_no,
                  d.dst_name  AS district_name,
                  dv.div_name AS division_name
           FROM ems_ambulance a
           LEFT JOIN ems_mas_districts d ON a.amb_district = d.dst_code
           LEFT JOIN ems_mas_division dv ON d.div_id = dv.div_code
           WHERE a.amb_rto_register_no IS NOT NULL
             AND TRIM(a.amb_rto_register_no) <> ''""",
        # fallback: join fail ho to bhi alerts insert hon (division/district NULL)
        """SELECT a.amb_rto_register_no AS ambulance_no,
                  NULL AS district_name, NULL AS division_name
           FROM ems_ambulance a
           WHERE a.amb_rto_register_no IS NOT NULL
             AND TRIM(a.amb_rto_register_no) <> ''""",
    ]
    rows = []
    for i, q in enumerate(queries):
        try:
            rows = await database2.fetch_all(q)
            if i == 1:
                fuel_logger.warning("Fuel: district/division join fail hua, bina division/district ke chala")
            break
        except Exception as e:
            fuel_logger.error(f"Fuel vehicle query {i + 1} fail: {str(e)[:200]}")

    info = {}
    for r in rows:
        plate = str(r["ambulance_no"]).strip()
        key = normalize_vehicle_number(plate)
        if not key or fuel_is_invalid(key):
            continue
        info[key] = {
            "plate": plate,
            "district": r["district_name"],
            "division": r["division_name"],
        }
    with_div = sum(1 for v in info.values() if v["division"])
    fuel_logger.info(f"Fuel vehicles loaded: {len(info)} (division mila: {with_div})")
    return info


# ---------------- Pilot (MySQL: ems_app_login_session + ems_colleague) ----------------
async def fuel_fetch_pilots(plates):
    """
    Har vehicle ki sabse latest modify_sync_data wali row.
    status = 1  -> pilot_name (first+mid+last ek column me) + clg_mobile_no
    warna       -> "MDT not logged in", mobile NULL
    Query fail ho to None return (pilot fields NULL rahenge, galat 'not logged in' nahi likhenge).
    """
    keys = sorted({normalize_vehicle_number(p) for p in plates if p})
    if not keys:
        return {}
    result = {}
    try:
        for i in range(0, len(keys), 400):
            part = keys[i:i + 400]
            ph = ", ".join(f":v{j}" for j in range(len(part)))
            params = {f"v{j}": part[j] for j in range(len(part))}
            rows = await database.fetch_all(
                f"""
                SELECT s.vehicle_no, s.status, s.modify_sync_data,
                       c.clg_first_name, c.clg_mid_name, c.clg_last_name, c.clg_mobile_no
                FROM ems_app_login_session s
                LEFT JOIN ems_colleague c ON c.clg_id = s.clg_id
                WHERE UPPER(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(s.vehicle_no, ' ', ''), '-', ''), '.', ''), '_', ''), '/', '')) IN ({ph})
                ORDER BY s.modify_sync_data DESC, s.id DESC
                """,
                params
            )
            for r in rows:
                k = normalize_vehicle_number(r["vehicle_no"])
                if k in result:
                    continue            # latest modify_sync_data wali row pehle aati hai
                if str(r["status"]).strip() == "1":
                    name = " ".join(
                        str(x).strip()
                        for x in (r["clg_first_name"], r["clg_mid_name"], r["clg_last_name"])
                        if x and str(x).strip()
                    )
                    result[k] = {"pilot_name": name or None, "pilot_mobile": r["clg_mobile_no"]}
                else:
                    result[k] = {"pilot_name": FUEL_NOT_LOGGED_IN, "pilot_mobile": None}
        return result
    except Exception as e:
        fuel_logger.error(f"❌ Fuel pilot lookup (MySQL) fail: {type(e).__name__}: {e}")
        return None


def fuel_pilot_for(pilots, plate):
    if pilots is None:
        return None, None
    p = pilots.get(normalize_vehicle_number(plate))
    if not p:
        return FUEL_NOT_LOGGED_IN, None      # is gaadi ka koi session hi nahi mila
    return p["pilot_name"], p["pilot_mobile"]


# ---------------- Alert insert ----------------
async def insert_fuel_alert_if_not_exists(
    ambulance_no, alert_type, severity, remark, lat, long, division, district,
    location=None, fuel_percent=None, drain_liters=None, event_time=None,
    pilot_name=None, pilot_mobile=None
):
    """Returns 'inserted' / 'exists' / 'error'."""
    try:
        now_ist = fuel_now()
        day_start = now_ist.replace(hour=0, minute=0, second=0, microsecond=0)

        if alert_type == "FUEL_DRAIN":
            # aaj is gaadi ka drain alert abhi open ho, ya wahi drain event pehle aa chuka ho -> skip
            existing = await database2.fetch_one(
                """SELECT alert_id FROM fuel_alerts
                   WHERE ambulance_no = :amb AND alert_type = :type
                     AND ((is_closed = FALSE AND created_at >= :day_start)
                          OR (CAST(:et AS timestamp) IS NOT NULL AND event_time = CAST(:et AS timestamp)))
                   LIMIT 1""",
                {"amb": ambulance_no, "type": alert_type, "day_start": day_start, "et": event_time}
            )
        else:
            # aaj is gaadi ka ye type abhi open ho -> skip. Close ho chuka ho to naya ban sakta hai
            existing = await database2.fetch_one(
                """SELECT alert_id FROM fuel_alerts
                   WHERE ambulance_no = :amb AND alert_type = :type
                     AND is_closed = FALSE AND created_at >= :day_start
                   LIMIT 1""",
                {"amb": ambulance_no, "type": alert_type, "day_start": day_start}
            )
        if existing:
            return "exists"

        params = {
            "alert_type": alert_type,
            "ambulance_no": ambulance_no,
            "severity": severity,
            "remark": remark,
            "latitude": str(lat) if lat is not None else None,
            "longitude": str(long) if long is not None else None,
            "alert_datetime": now_ist,
            "created_at": now_ist,
            "updated_at": now_ist,
            "fuel_percentage": fuel_percent,
            "drain_liters": drain_liters,
            "event_time": event_time,
            "location": location,
            "division": division,
            "district": district,
            "level": 2,                      # DM se start (Pilot ko nahi jayega)
            "status": "Escalated To DM",
            "dm_send_datetime": now_ist,
            "pilot_name": pilot_name,
            "pilot_mobile": fuel_mobile_value(pilot_mobile),
        }

        row = await database2.fetch_one(
            """INSERT INTO fuel_alerts (
                alert_type, ambulance_no, severity, remark, latitude, longitude, alert_datetime,
                created_at, updated_at,
                fuel_percentage, drain_liters, event_time, location, division, district,
                level, status, dm_send_datetime, pilot_name, pilot_mobile
            ) VALUES (
                :alert_type, :ambulance_no, :severity, :remark, :latitude, :longitude, :alert_datetime,
                :created_at, :updated_at,
                :fuel_percentage, :drain_liters, :event_time, :location, :division, :district,
                :level, :status, :dm_send_datetime, :pilot_name, :pilot_mobile
            ) RETURNING *""",
            params
        )

        if row:
            manager.broadcast({"type": "FUEL_ALERT_NEW", "data": serialize_row(row)})
            fuel_logger.info(
                f"✅ FUEL ALERT INSERTED: id={row['alert_id']} | {ambulance_no} | {alert_type} | "
                f"{severity} | pilot={pilot_name}"
            )
            return "inserted"

    except Exception as e:
        fuel_logger.exception(f"❌ insert_fuel_alert FAILED for {ambulance_no} {alert_type}: {e}")
    return "error"


# ============================================================
# WORKER 1: Fuel Level (har 5 min, batch)
# ============================================================
async def fuel_level_tracking_worker():
    fuel_logger.info("🚀 Fuel Level Tracking Worker STARTED")
    while True:
        try:
            # lock TTL bada rakha: pehli cycle me bisect se time lag sakta hai
            if not await fuel_try_lock("fuel_level_worker_lock", 900000):
                await asyncio.sleep(30)
                continue

            await fuel_check_columns()
            info = await fuel_load_vehicles()
            plates = list(info.keys())
            if not plates:
                fuel_logger.warning("Fuel Level: ems_ambulance se koi vehicle nahi mili")
                await asyncio.sleep(FUEL_LEVEL_INTERVAL)
                continue

            st = dict(sent=len(plates), returned=0, no_fuel=0, not_today=0, above_50=0,
                      alerts_needed=0, inserted=0, exists=0, errors=0, batch_fail=0)
            candidates = []

            async with httpx.AsyncClient(timeout=60) as client:
                for i in range(0, len(plates), FUEL_LEVEL_CHUNK):
                    chunk = plates[i:i + FUEL_LEVEL_CHUNK]
                    data, msg = await fuel_post_batch(
                        client,
                        f"{FUEL_BASE}?token=getUserVehicleLiveData&ProjectId={FUEL_PROJECT_ID}",
                        chunk, "vehicle_nos", {}
                    )
                    if data is None:
                        st["batch_fail"] += 1
                        fuel_logger.warning(f"Fuel Level batch fail: {msg[:200]}")
                        continue

                    rows = data.get("data") or []
                    fuel_logger.info(f"Fuel Level batch: sent={len(chunk)} returned={len(rows)}")

                    for vehicle in rows:
                        st["returned"] += 1
                        plate_no = vehicle.get("plate_no")
                        gps = vehicle.get("gps") or {}
                        fuel_percent = fuel_extract_percent(vehicle.get("can_or_obd_parameters"))
                        gps_time = gps.get("gps_actual_date_time")

                        if FUEL_DEBUG:
                            fuel_logger.info(f"⛽ {plate_no} | fuel={fuel_percent} | gps_time={gps_time}")

                        if not plate_no or fuel_percent is None:
                            st["no_fuel"] += 1
                            continue
                        if FUEL_TODAY_ONLY and not fuel_gps_is_today(gps_time):
                            st["not_today"] += 1
                            continue

                        rule = fuel_level_rule(fuel_percent)
                        if not rule:
                            st["above_50"] += 1
                            continue

                        details = info.get(normalize_vehicle_number(plate_no), {})
                        candidates.append({
                            "plate": details.get("plate", plate_no),
                            "rule": rule, "fuel": fuel_percent, "gps": gps,
                            "division": details.get("division"),
                            "district": details.get("district"),
                        })
                    await asyncio.sleep(1)

            st["alerts_needed"] = len(candidates)
            pilots = await fuel_fetch_pilots([c["plate"] for c in candidates]) if candidates else {}

            for c in candidates:
                pname, pmobile = fuel_pilot_for(pilots, c["plate"])
                res = await insert_fuel_alert_if_not_exists(
                    ambulance_no=c["plate"],
                    alert_type=c["rule"][0], severity=c["rule"][1], remark=c["rule"][2],
                    lat=c["gps"].get("latitude"), long=c["gps"].get("longitude"),
                    division=c["division"], district=c["district"],
                    location=c["gps"].get("location"), fuel_percent=c["fuel"],
                    pilot_name=pname, pilot_mobile=pmobile,
                )
                key = {"inserted": "inserted", "exists": "exists"}.get(res, "errors")
                st[key] += 1

            fuel_logger.info(f"⛽ Fuel Level cycle: {st}")

        except Exception as e:
            fuel_logger.exception(f"Fuel Level Worker Error: {e}")

        await asyncio.sleep(FUEL_LEVEL_INTERVAL)


# ============================================================
# WORKER 2: Fuel Drain (har 16 min, ek batch call)
# ============================================================
async def fuel_drain_wait_seconds():
    """Pichli drain call ko 15 min nahi hue to kitna ruka jaye (restart ke baad bhi sahi)."""
    try:
        raw = await redis_client.get(FUEL_DRAIN_TS_KEY)
        if raw:
            last = float(raw if isinstance(raw, str) else raw.decode())
            return max(0.0, FUEL_DRAIN_MIN_GAP - (time.time() - last))
    except Exception:
        pass
    return 0.0


async def fuel_drain_tracking_worker():
    fuel_logger.info("🚀 Fuel Drain Tracking Worker STARTED")
    while True:
        try:
            if not await fuel_try_lock("fuel_drain_worker_lock", 1100000):
                await asyncio.sleep(30)
                continue

            await fuel_check_columns()

            wait = await fuel_drain_wait_seconds()
            if wait > 0:
                fuel_logger.info(f"⛽ Drain: pichli call ko 15 min nahi hue, {int(wait)}s ruk raha hu")
                await asyncio.sleep(wait)

            info = await fuel_load_vehicles()
            plates = list(info.keys())
            if not plates:
                fuel_logger.warning("Fuel Drain: ems_ambulance se koi vehicle nahi mili")
                await asyncio.sleep(FUEL_DRAIN_INTERVAL)
                continue

            day_str = FUEL_DRAIN_DATE or fuel_now().strftime("%d-%m-%Y")
            st = dict(date=day_str, sent=len(plates), returned=0, drain_events=0, not_today=0,
                      inserted=0, exists=0, errors=0, batch_fail=0)
            events = []

            async with httpx.AsyncClient(timeout=120) as client:
                for i in range(0, len(plates), FUEL_DRAIN_CHUNK):
                    chunk = plates[i:i + FUEL_DRAIN_CHUNK]
                    # call se PEHLE time likho (fail hui call bhi API limit me ginti hai)
                    await redis_client.set(FUEL_DRAIN_TS_KEY, str(time.time()))
                    data, msg = await fuel_post_batch(
                        client, f"{FUEL_BASE}?token=getFuelEvents",
                        chunk, "vehicle_no",    # drain API me key 'vehicle_no' hai (comma-separated)
                        {"date": day_str, "event_type": "drain", "project_id": FUEL_PROJECT_ID},
                        bisect=False            # drain API 15 min me 1 hi call leti hai
                    )
                    if data is None:
                        st["batch_fail"] += 1
                        fuel_logger.warning(f"Fuel Drain batch fail: {msg[:200]}")
                        if "wait for 15" in msg.lower():
                            break
                        continue

                    rows = data.get("data") or []
                    fuel_logger.info(f"Fuel Drain batch: sent={len(chunk)} returned={len(rows)} date={day_str}")

                    for vd in rows:
                        st["returned"] += 1
                        plate_no = vd.get("vehicle_no") or vd.get("plate_no")
                        details = info.get(normalize_vehicle_number(plate_no), {})

                        for event in vd.get("fuel_data") or []:
                            if str(event.get("event_type", "")).lower() != "drain":
                                continue
                            st["drain_events"] += 1
                            et = fuel_parse_event_time(event.get("event_start_time"))
                            if FUEL_TODAY_ONLY and (not et or et.date() != fuel_now().date()):
                                st["not_today"] += 1
                                continue
                            events.append({
                                "plate": details.get("plate", plate_no),
                                "event": event, "et": et,
                                "division": details.get("division"),
                                "district": details.get("district"),
                            })

            pilots = await fuel_fetch_pilots([e["plate"] for e in events]) if events else {}

            for e in events:
                ev = e["event"]
                liters = fuel_num(ev.get("value"))
                pname, pmobile = fuel_pilot_for(pilots, e["plate"])
                res = await insert_fuel_alert_if_not_exists(
                    ambulance_no=e["plate"], alert_type="FUEL_DRAIN", severity="CRITICAL",
                    remark=f"Fuel drain detected: {liters} ltr",
                    lat=ev.get("latitude"), long=ev.get("longitude"),
                    division=e["division"], district=e["district"],
                    location=ev.get("location"), drain_liters=liters, event_time=e["et"],
                    pilot_name=pname, pilot_mobile=pmobile,
                )
                key = {"inserted": "inserted", "exists": "exists"}.get(res, "errors")
                st[key] += 1

            fuel_logger.info(f"⛽ Fuel Drain cycle: {st}")

        except Exception as e:
            fuel_logger.exception(f"Fuel Drain Worker Error: {e}")

        await asyncio.sleep(FUEL_DRAIN_INTERVAL)


# ============================================================
# WORKER 3: Fuel alerts escalation bump (DM -> ZM -> OM -> SH -> COO -> CBO)
# ============================================================
async def fuel_alert_bump_worker():
    fuel_logger.info("🚀 Fuel Alert Bump Worker STARTED")
    while True:
        try:
            if not await fuel_try_lock("fuel_bump_worker_lock", 90000):
                await asyncio.sleep(15)
                continue

            rows = await database2.fetch_all(
                """SELECT alert_id, ambulance_no, level, created_at FROM fuel_alerts
                   WHERE is_closed = FALSE AND escalate_status = '1' AND level < 7
                   ORDER BY created_at LIMIT 1000"""
            )

            for r in rows:
                alert_id = int(r["alert_id"])
                cur = r["level"] or 2
                elapsed = elapsed_minutes_since(r["created_at"])
                new_level = min(max(get_level_for_elapsed_minutes(elapsed), 2), 7)
                if new_level <= cur:
                    continue

                # beech ke levels ke send_datetime bhi bhar do (agar skip hue ho)
                sets = ", ".join(
                    f"{ESC_FLOW_LEVEL_MAP[l]}_send_datetime = COALESCE({ESC_FLOW_LEVEL_MAP[l]}_send_datetime, :now)"
                    for l in range(cur + 1, new_level + 1)
                )
                now_ist = fuel_now()
                row = await database2.fetch_one(
                    f"""UPDATE fuel_alerts
                        SET level = :lvl, status = :stat, {sets}, updated_at = :now
                        WHERE alert_id = :aid AND is_closed = FALSE
                        RETURNING *""",
                    {"lvl": new_level, "stat": f"Escalated To {ROLE_NAMES[new_level]}",
                     "now": now_ist, "aid": alert_id}
                )
                if not row:
                    continue

                change = {
                    "alert_id": alert_id,
                    "ambulance_no": r["ambulance_no"],
                    "from_level": cur,
                    "from_role": ROLE_NAMES.get(cur),
                    "to_level": new_level,
                    "to_role": ROLE_NAMES[new_level],
                    "elapsed_minutes": elapsed,
                }
                manager.broadcast({
                    "type": "FUEL_ALERT_BUMPED",
                    "data": serialize_row(row),
                    "change": change,
                })
                fuel_logger.info(
                    f"⛽ FUEL BUMP: alert_id={alert_id} {r['ambulance_no']} "
                    f"{ROLE_NAMES.get(cur)} -> {ROLE_NAMES[new_level]} (elapsed={elapsed} min)"
                )

        except Exception as e:
            fuel_logger.exception(f"Fuel Alert Bump Error: {e}")

        await asyncio.sleep(FUEL_BUMP_INTERVAL)


#################################################################################################
# ============================================================
# WebSocket

def fuel_parse_types(alert_type):
    # FUEL_LEVEL = Critical+Low+Normal, FUEL_DRAIN = drain. Comma se kai de sakte ho.
    types = []
    for t in (alert_type or "").split(","):
        t = t.strip().upper()
        if t == "FUEL_LEVEL":
            types += ["FUEL_LEVEL_CRITICAL", "FUEL_LEVEL_LOW", "FUEL_LEVEL_NORMAL"]
        elif t in ("FUEL_DRAIN", "FUEL_LEVEL_CRITICAL", "FUEL_LEVEL_LOW", "FUEL_LEVEL_NORMAL"):
            types.append(t)
    return types


async def fuel_fetch_alerts(level, view, district_list, division_list=None, type_list=None, limit=1000):
    conds, params = [], {"limit": limit}

    if view == "active":
        conds += ["is_closed = FALSE", "escalate_status = '1'"]
    elif view == "closed":
        conds.append("is_closed = TRUE")

    if level is not None:
        prefix = ESC_FLOW_LEVEL_MAP[level]          # dm/zm/om/sh/coo/cbo
        params["level"] = level
        if view == "active":
            conds.append("level = :level")
        else:
            conds.append(f"(level = :level OR {prefix}_action IS NOT NULL)")

    if district_list:
        ph = []
        for i, d in enumerate(district_list):
            params[f"d{i}"] = d
            ph.append(f":d{i}")
        conds.append(f"LOWER(COALESCE(district, '')) IN ({', '.join(ph)})")

    if division_list:
        ph = []
        for i, d in enumerate(division_list):
            params[f"v{i}"] = d
            ph.append(f":v{i}")
        conds.append(f"LOWER(COALESCE(division, '')) IN ({', '.join(ph)})")

    if type_list:
        ph = []
        for i, t in enumerate(type_list):
            params[f"t{i}"] = t
            ph.append(f":t{i}")
        conds.append(f"alert_type IN ({', '.join(ph)})")

    if FUEL_TODAY_ONLY:
        params["day_start"] = fuel_now().replace(hour=0, minute=0, second=0, microsecond=0)
        conds.append("created_at >= :day_start")

    where = " AND ".join(conds) if conds else "1=1"
    rows = await database2.fetch_all(
        f"SELECT * FROM fuel_alerts WHERE {where} ORDER BY created_at DESC LIMIT :limit",
        params
    )
    return [serialize_row(r) for r in rows]


def fuel_ws_should_send(payload: dict, level, view, district_list, division_list=None, type_list=None) -> bool:
    t = payload.get("type")
    if t not in ("FUEL_ALERT_NEW", "FUEL_ALERT_BUMPED", "FUEL_ALERT_CLOSED"):
        return False
    if view == "closed" and t != "FUEL_ALERT_CLOSED":
        return False

    data = payload.get("data") or {}
    if district_list:
        d = (data.get("district") or "").strip().lower()
        if d not in district_list:
            return False
    if type_list and (data.get("alert_type") or "") not in type_list:
        return False
    if division_list:
        v = (data.get("division") or "").strip().lower()
        if v not in division_list:
            return False

    if level is None:
        return True
    if t == "FUEL_ALERT_BUMPED":
        ch = payload.get("change") or {}
        return level in (ch.get("from_level"), ch.get("to_level"))   # purane level se hatane + naye me dikhane
    if t == "FUEL_ALERT_CLOSED":
        return data.get("level") == level or payload.get("closed_at_level") == level
    return data.get("level") == level


@app.websocket("/ws/fuel_alerts")
async def fuel_alerts_ws(
    websocket: WebSocket,
    level: Optional[int] = Query(default=None),
    view: str = Query(default="active"),
    district: Optional[str] = Query(default=None),
    division: Optional[str] = Query(default=None),
    alert_type: Optional[str] = Query(default=None),
):
    if level is not None and (level < 2 or level > 7):
        await websocket.accept()
        await websocket.send_json({"type": "ERROR", "message": "Invalid level. Use 2 to 7.",
                                   "valid_levels": {2: "DM", 3: "ZM", 4: "OM", 5: "SH", 6: "COO", 7: "CBO"}})
        await websocket.close(code=1008)
        return

    if view not in FUEL_VIEWS:
        await websocket.accept()
        await websocket.send_json({"type": "ERROR", "message": "Invalid view. Use: active, closed or all",
                                   "valid_values": list(FUEL_VIEWS)})
        await websocket.close(code=1008)
        return

    user_id = "anonymous"      # token / JWT check hata diya

    district_list = [d.strip().lower() for d in (district or "").split(",") if d.strip()]
    division_list = [d.strip().lower() for d in (division or "").split(",") if d.strip()]
    type_list = fuel_parse_types(alert_type)
    if alert_type and not type_list:
        await websocket.accept()
        await websocket.send_json({"type": "ERROR", "message": "Invalid alert_type.",
                                   "valid_values": ["FUEL_LEVEL", "FUEL_DRAIN", "FUEL_LEVEL_CRITICAL",
                                                    "FUEL_LEVEL_LOW", "FUEL_LEVEL_NORMAL"]})
        await websocket.close(code=1008)
        return
    role_label = ROLE_NAMES.get(level, "ALL") if level else "ALL"

    conn_info = await manager.connect(websocket, user_id)
    queue = conn_info["queue"]
    sender = None
    receiver = None

    try:
        alerts = await fuel_fetch_alerts(level, view, district_list, division_list, type_list)
        await websocket.send_json({
            "type": "FUEL_ALERT_INITIAL",
            "level": level,
            "level_name": role_label,
            "view": view,
            "alert_type": alert_type,
            "count": len(alerts),
            "data": alerts,
        })
        fuel_logger.info(f"📤 FUEL_ALERT_INITIAL sent: {len(alerts)} alerts | role={role_label} view={view}")

        async def drain_loop():
            while True:
                payload = await queue.get()
                if not fuel_ws_should_send(payload, level, view, district_list, division_list, type_list):
                    continue
                if not await manager.safe_send(websocket, payload):
                    break

        async def client_listener():
            while True:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"type": "PONG"})

        sender = asyncio.create_task(drain_loop())
        receiver = asyncio.create_task(client_listener())
        done, pending = await asyncio.wait([sender, receiver], return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    except WebSocketDisconnect:
        pass
    except Exception as e:
        fuel_logger.exception(f"fuel_alerts_ws FAILED: {e}")
    finally:
        for t in (sender, receiver):
            if t and not t.done():
                t.cancel()
        manager.disconnect(websocket)

##############################################################################################
#Fuel take action api

class FuelActionRequest(BaseModel):
    alert_id: Union[str, int]
    action_by: Optional[str] = "unknown"
    action_by_role: Optional[str] = None
    action_remark: Optional[str] = ""
    action_type: Optional[str] = "acknowledge"


@app.post("/api/fuel/take_action/{level}")
async def fuel_take_action(level: int, payload: FuelActionRequest):
    try:
        if level < 2 or level > 7:
            return {"status": "error", "message": f"Invalid level: {level}. Valid levels for fuel alerts are 2 to 7 (DM to CBO).",
                    "valid_levels": {2: "DM", 3: "ZM", 4: "OM", 5: "SH", 6: "COO", 7: "CBO"}}

        aid = safe_int(payload.alert_id)
        if not aid:
            return {"status": "error", "message": "alert_id is required."}

        existing = await database2.fetch_one(
            "SELECT alert_id, is_closed FROM fuel_alerts WHERE alert_id = :aid", {"aid": aid}
        )
        if not existing:
            return {"status": "error", "message": f"Alert {aid} was not found."}
        if existing["is_closed"]:
            return {"status": "error", "message": "The alert was already closed."}

        role_prefix = ESC_FLOW_LEVEL_MAP[level]
        action_by = payload.action_by or "unknown"
        action_remark = payload.action_remark or ""
        action_by_role = payload.action_by_role or ROLE_NAMES[level]
        now_ist = fuel_now()

        row = await database2.fetch_one(
            f"""UPDATE fuel_alerts
                SET is_closed = TRUE, escalate_status = '2', status = 'Closed',
                    action_by = :by, action_remark = :remark,
                    {role_prefix}_action = :remark, {role_prefix}_action_datetime = :now,
                    updated_at = :now
                WHERE alert_id = :aid AND is_closed = FALSE
                RETURNING *""",
            {"by": action_by, "remark": action_remark, "now": now_ist, "aid": aid}
        )
        if not row:
            return {"status": "error", "message": "The alert was already closed."}

        out = serialize_row(row)
        action_details = {
            "alert_id": aid,
            "action_by": action_by,
            "action_by_role": action_by_role,
            "action_by_level": level,
            "action_remark": action_remark,
            "action_type": payload.action_type,
            "action_taken_at": now_ist.strftime("%Y-%m-%d %H:%M:%S"),
        }
        manager.broadcast({
            "type": "FUEL_ALERT_CLOSED",
            "data": out,
            "action_details": action_details,
            "closed_by": action_by,
            "closed_at_level": level,
            "closed_by_role": action_by_role,
            "action_remark": action_remark,
        })
        fuel_logger.info(f"✅ FUEL TAKE ACTION: alert_id={aid} closed by {action_by_role} ({action_by})")

        return {"data": {"status": "success", "message": "Action taken, fuel alert closed.",
                         "action_details": action_details, "alert": out}}

    except Exception as e:
        fuel_logger.exception(f"fuel_take_action FAILED: {e}")
        return {"status": "error", "message": str(e)}

######################################################################################3
FUEL_LEVEL_LABELS = {
    "FUEL_LEVEL_CRITICAL": "Critical",
    "FUEL_LEVEL_LOW": "Low",
    "FUEL_LEVEL_NORMAL": "Normal",
}
FUEL_ROLE_ORDER = ["dm", "zm", "om", "sh", "coo", "cbo"]


def fuel_fmt_dt(v):
    if not v:
        return None
    try:
        return v.strftime("%d-%m-%Y %H:%M")
    except Exception:
        return str(v)


def fuel_report_row(d):
    """DB row -> report row (sirf kaam ki fields)."""
    is_closed = bool(d.get("is_closed"))
    a_type = d.get("alert_type") or ""
    level = safe_int(d.get("level")) or 2

    closed_role, closed_at = None, None
    for p in FUEL_ROLE_ORDER:
        act, act_at = d.get(f"{p}_action"), d.get(f"{p}_action_datetime")
        if act is not None or act_at:
            closed_role, closed_at = p.upper(), act_at
    if is_closed and not closed_at:
        closed_at = d.get("updated_at")

    return {
        "alert_id": d.get("alert_id"),
        "alert_type": a_type,
        "level_label": FUEL_LEVEL_LABELS.get(a_type, a_type),
        "severity": d.get("severity"),
        "ambulance_no": d.get("ambulance_no"),
        "division": d.get("division"),
        "district": d.get("district"),
        "pilot_name": d.get("pilot_name"),
        "pilot_mobile": str(d.get("pilot_mobile")) if d.get("pilot_mobile") is not None else None,
        "fuel_percentage": to_float(d.get("fuel_percentage")),
        "drain_liters": to_float(d.get("drain_liters")),
        "event_time": fuel_fmt_dt(d.get("event_time")),
        "location": d.get("location"),
        "latitude": d.get("latitude"),
        "longitude": d.get("longitude"),
        "created_at": fuel_fmt_dt(d.get("created_at")),
        "closed_at": fuel_fmt_dt(closed_at) if is_closed else None,
        "current_level": "Closed (Action Taken)" if is_closed else ROLE_NAMES.get(level, "DM"),
        "state": "Closed" if is_closed else "Open",
        "closed_by": d.get("action_by") if is_closed else None,
        "closed_by_role": closed_role if is_closed else None,
        "action_remark": d.get("action_remark") if is_closed else None,
    }


def fuel_style_header(ws, row=1):
    fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    font = Font(color="FFFFFF", bold=True)
    for cell in ws[row]:
        if cell.value is not None:
            cell.fill = fill
            cell.font = font
            cell.alignment = Alignment(horizontal="center", vertical="center")


def fuel_autowidth(ws):
    for col in ws.columns:
        width = 0
        for cell in col:
            if cell.value is not None:
                width = max(width, len(str(cell.value)))
        ws.column_dimensions[col[0].column_letter].width = min(width + 3, 60)


def fuel_build_report_excel(rows):
    level_rows = [r for r in rows if r["alert_type"] != "FUEL_DRAIN"]
    drain_rows = [r for r in rows if r["alert_type"] == "FUEL_DRAIN"]

    # ---------------- Sheet 1: Fuel Alerts (Critical / Low / Normal) ----------------
    level_cols = [
        ("Sr No", None), ("Alert ID", "alert_id"), ("Alert Type", "level_label"),
        ("Severity", "severity"), ("Ambulance Number", "ambulance_no"),
        ("Division", "division"), ("District", "district"),
        ("Pilot Name", "pilot_name"), ("Pilot Mobile", "pilot_mobile"),
        ("Fuel %", "fuel_percentage"), ("Location", "location"),
        ("Latitude", "latitude"), ("Longitude", "longitude"),
        ("Alert Generated Date", "created_at"), ("Alert Closed Datetime", "closed_at"),
        ("Current Escalation Level", "current_level"), ("Escalation Status", "state"),
        ("Closed By", "closed_by"), ("Closed By Role", "closed_by_role"),
        ("Action Remark", "action_remark"),
    ]
    # ---------------- Sheet 2: Fuel Drain ----------------
    drain_cols = [
        ("Sr No", None), ("Alert ID", "alert_id"), ("Severity", "severity"),
        ("Ambulance Number", "ambulance_no"),
        ("Division", "division"), ("District", "district"),
        ("Pilot Name", "pilot_name"), ("Pilot Mobile", "pilot_mobile"),
        ("Drain (Litres)", "drain_liters"), ("Drain Event Time", "event_time"),
        ("Location", "location"), ("Latitude", "latitude"), ("Longitude", "longitude"),
        ("Alert Generated Date", "created_at"), ("Alert Closed Datetime", "closed_at"),
        ("Current Escalation Level", "current_level"), ("Escalation Status", "state"),
        ("Closed By", "closed_by"), ("Closed By Role", "closed_by_role"),
        ("Action Remark", "action_remark"),
    ]

    def to_df(data, cols, empty_msg):
        if not data:
            return pd.DataFrame([{"Message": empty_msg}])
        out = []
        for i, r in enumerate(data, 1):
            out.append({name: (i if key is None else r.get(key)) for name, key in cols})
        return pd.DataFrame(out)

    df_level = to_df(level_rows, level_cols, "No Fuel Level Alert Data Found")
    df_drain = to_df(drain_rows, drain_cols, "No Fuel Drain Alert Data Found")

    # ---------------- Sheet 3: Summary ----------------
    def cnt(lst, state=None):
        return len([r for r in lst if state is None or r["state"] == state])

    df_summary = pd.DataFrame([{
        "Total Fuel Alerts (Level + Drain)": len(rows),
        "Open Alerts": cnt(rows, "Open"),
        "Closed Alerts": cnt(rows, "Closed"),
        "Fuel Level Alerts": len(level_rows),
        "Fuel Drain Alerts": len(drain_rows),
    }])

    dist = {}
    for r in rows:
        k = (r.get("district") or "Unknown").strip() or "Unknown"
        d = dist.setdefault(k, {"total": 0, "open": 0, "closed": 0, "level": 0, "drain": 0})
        d["total"] += 1
        d["open" if r["state"] == "Open" else "closed"] += 1
        d["drain" if r["alert_type"] == "FUEL_DRAIN" else "level"] += 1
    dist_rows = [
        {"District": k, "Total Alerts": v["total"], "Open": v["open"], "Closed": v["closed"],
         "Fuel Level": v["level"], "Fuel Drain": v["drain"]}
        for k, v in sorted(dist.items(), key=lambda x: (-x[1]["total"], x[0]))
    ]
    df_district = pd.DataFrame(
        dist_rows or [{"District": "No Data", "Total Alerts": 0, "Open": 0,
                       "Closed": 0, "Fuel Level": 0, "Fuel Drain": 0}]
    )

    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df_level.to_excel(writer, sheet_name="Fuel Alerts", index=False)
        df_drain.to_excel(writer, sheet_name="Fuel Drain", index=False)
        df_summary.to_excel(writer, sheet_name="Summary", index=False, startrow=0)
        df_district.to_excel(writer, sheet_name="Summary", index=False, startrow=3)
        wb = writer.book
        format_worksheet(wb["Fuel Alerts"])
        format_worksheet(wb["Fuel Drain"])
        ws = wb["Summary"]
        fuel_style_header(ws, 1)
        fuel_style_header(ws, 4)
        ws.cell(row=3, column=1, value="District Wise Summary").font = Font(bold=True)
        fuel_autowidth(ws)
    return output.getvalue()


@app.get("/api/fuel/report/download")
async def fuel_report_download(
    range_type: str = Query("today", enum=["today", "month", "all", "last_1_hr"])
):
    now_ist = fuel_now()
    day_start = now_ist.replace(hour=0, minute=0, second=0, microsecond=0)
    params = {}
    if range_type == "today":
        where = "created_at >= :r_start AND created_at < :r_end"
        params = {"r_start": day_start, "r_end": day_start + timedelta(days=1)}
    elif range_type == "month":
        where = "created_at >= :r_start"
        params = {"r_start": day_start.replace(day=1)}
    elif range_type == "last_1_hr":
        where = "created_at >= :r_start"
        params = {"r_start": now_ist - timedelta(hours=1)}
    else:
        where = "1=1"

    db_rows = await database2.fetch_all(
        f"SELECT * FROM fuel_alerts WHERE {where} ORDER BY created_at DESC, alert_id DESC",
        params,
    )
    rows = [fuel_report_row(dict(r)) for r in db_rows]

    excel_bytes = await asyncio.to_thread(fuel_build_report_excel, rows)
    file_name = f"Fuel_Alerts_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
    return StreamingResponse(
        io.BytesIO(excel_bytes),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={file_name}"},
    )
######################################################################################

######################################################################################

# ============================================================
@app.get("/api/fuel/history")
async def fuel_history(
    range_type: str = Query("today", enum=["today", "month", "all"]),
    status: str = Query("all", enum=["all", "active", "closed"]),
    alert_type: Optional[str] = Query(None),
    district: Optional[str] = Query(None),
    division: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: Optional[int] = Query(None, ge=1, le=5000),
):
    try:
        now_ist = fuel_now()
        day_start = now_ist.replace(hour=0, minute=0, second=0, microsecond=0)
        conds, params = [], {}

        # ---- date range ----
        if range_type == "today":
            conds.append("created_at >= :r_start AND created_at < :r_end")
            params["r_start"] = day_start
            params["r_end"] = day_start + timedelta(days=1)
        elif range_type == "month":
            conds.append("created_at >= :r_start")
            params["r_start"] = day_start.replace(day=1)

        # ---- alert type ----
        if alert_type:
            types = []
            for t in alert_type.split(","):
                t = t.strip().upper()
                if t == "FUEL_LEVEL":
                    types += ["FUEL_LEVEL_CRITICAL", "FUEL_LEVEL_LOW", "FUEL_LEVEL_NORMAL"]
                elif t:
                    types.append(t)
            if types:
                ph = []
                for i, t in enumerate(types):
                    params[f"t{i}"] = t
                    ph.append(f":t{i}")
                conds.append(f"alert_type IN ({', '.join(ph)})")

        # ---- district / division ----
        for col, val, pfx in (("district", district, "d"), ("division", division, "v")):
            items = [x.strip().lower() for x in (val or "").split(",") if x.strip()]
            if items:
                ph = []
                for i, x in enumerate(items):
                    params[f"{pfx}{i}"] = x
                    ph.append(f":{pfx}{i}")
                conds.append(f"LOWER(COALESCE({col}, '')) IN ({', '.join(ph)})")

        base_where = " AND ".join(conds) if conds else "1=1"

        # ---- summary (status filter se pehle, taaki active/closed dono ka count dikhe) ----
        s = await database2.fetch_one(
            f"""SELECT COUNT(*) AS total,
                       COUNT(*) FILTER (WHERE is_closed = FALSE) AS active,
                       COUNT(*) FILTER (WHERE is_closed = TRUE)  AS closed,
                       COUNT(*) FILTER (WHERE alert_type = 'FUEL_DRAIN') AS fuel_drain,
                       COUNT(*) FILTER (WHERE alert_type <> 'FUEL_DRAIN') AS fuel_level
                FROM fuel_alerts WHERE {base_where}""",
            params,
        )
        summary = {
            "total": int(s["total"] or 0),
            "active": int(s["active"] or 0),
            "closed": int(s["closed"] or 0),
            "fuel_level": int(s["fuel_level"] or 0),
            "fuel_drain": int(s["fuel_drain"] or 0),
        } if s else {"total": 0, "active": 0, "closed": 0, "fuel_level": 0, "fuel_drain": 0}

        # ---- status filter ----
        where = base_where
        if status == "active":
            where += " AND is_closed = FALSE"
            total_rows = summary["active"]
        elif status == "closed":
            where += " AND is_closed = TRUE"
            total_rows = summary["closed"]
        else:
            total_rows = summary["total"]

        q = dict(params)
        sql = f"""SELECT * FROM fuel_alerts WHERE {where}
                ORDER BY created_at DESC, alert_id DESC"""
        if page_size:                      # page_size diya ho tabhi pagination
            sql += " LIMIT :limit OFFSET :offset"
            q["limit"] = page_size
            q["offset"] = (page - 1) * page_size
        db_rows = await database2.fetch_all(sql, q)

        data = []
        for r in db_rows:
            d = dict(r)
            row = fuel_report_row(d)
            row["updated_at"] = fuel_fmt_dt(d.get("updated_at"))
            data.append(row)

        return {
            "status": "success",
            "filters": {
                "range_type": range_type, "status": status, "alert_type": alert_type,
                "district": district, "division": division,
            },
            "summary": summary,
            "pagination": {
                "page": page if page_size else 1,
                "page_size": page_size,          # None = sab ek saath
                "total_rows": total_rows,
                "total_pages": ((total_rows + page_size - 1) // page_size) if page_size else 1,
            },
            "data": data,
        }

    except Exception as e:
        fuel_logger.exception(f"fuel_history FAILED: {e}")
        return {"status": "error", "message": str(e)}
######################################################################################

######################################################################################
# ============================================================
# AMBULANCE LIVE FUEL STATUS (sirf live Fuel Level + Fuel Drain)
#   GET /api/fuel/ambulance-status?ambulance_no=CG04NR5944&check=all|level|drain
# ============================================================
def fuel_level_label(p):
    if p is None:
        return "Unknown"
    if p <= 10:
        return "CRITICAL"
    if p <= 25:
        return "HIGH"
    if p <= 50:
        return "MEDIUM"
    return "OK"


def fuel_pick_vehicle(items, key):
    """
    GPS API ek plate ke liye kai device (IMEI) bhej sakti hai (purana + naya).
    Sabse latest gps_actual_date_time wali entry chunte hain; barabar ho to jisme fuel parameter ho.
    """
    cands = [v for v in (items or []) if normalize_vehicle_number(v.get("plate_no")) == key]
    if not cands:
        return None

    def rank(v):
        t = str((v.get("gps") or {}).get("gps_actual_date_time") or "")   # YYYY-MM-DD HH:MM:SS, string compare chalega
        has_fuel = fuel_extract_percent(v.get("can_or_obd_parameters")) is not None
        return (t, has_fuel)

    return max(cands, key=rank)


@app.get("/api/fuel/ambulance-status")
async def fuel_ambulance_status(
    ambulance_no: str = Query(..., description="CG04NR5944 or CG-04-NR-5944"),
    check: str = Query("all", enum=["all", "level", "drain"]),
):
    key = normalize_vehicle_number(ambulance_no)
    if not key:
        return {"status": "error", "message": "Invalid ambulance_no."}

    try:
        now_ist = fuel_now()
        result = {
            "status": "success",
            "ambulance_no": ambulance_no,
            "checked_at": now_ist.strftime("%d-%m-%Y %H:%M:%S"),
        }
        not_registered = fuel_is_invalid(key)

        # ================= FUEL LEVEL (live) =================
        if check in ("all", "level"):
            fl = {"source": "live", "fuel_percent": None, "fuel_status": None, "gps_time": None, "location": None}
            if not_registered:
                fl["message"] = "Vehicle is not registered in the GPS account"
            else:
                async with httpx.AsyncClient(timeout=60) as client:
                    data, msg = await fuel_post(
                        client, f"{FUEL_BASE}?token=getUserVehicleLiveData&ProjectId={FUEL_PROJECT_ID}",
                        {"vehicle_nos": key},
                    )
                if data is None:
                    fl["message"] = f"GPS data not available: {msg[:150]}"
                else:
                    vd = fuel_pick_vehicle(data.get("data"), key)
                    if not vd:
                        fl["message"] = "Vehicle not found in GPS response"
                    else:
                        gps = vd.get("gps") or {}
                        pct = fuel_extract_percent(vd.get("can_or_obd_parameters"))
                        fl.update({
                            "fuel_percent": pct,
                            "fuel_status": fuel_level_label(pct),
                            "gps_time": gps.get("gps_actual_date_time"),
                            "location": gps.get("location"),
                        })
                        if pct is None:
                            fl["message"] = "Fuel level not reported by GPS"
            result["fuel_level"] = fl

        # ================= FUEL DRAIN (live) =================
        if check in ("all", "drain"):
            fd = {"source": None, "events": []}
            use_db = False

            if not_registered:
                fd["message"] = "Vehicle is not registered in the GPS account"
            else:
                wait = await fuel_drain_wait_seconds()
                if wait > 0:
                    use_db = True
                    fd["message"] = (f"Drain API allows 1 call per 15 min. Live data will be available in {int(wait)} sec. "
                                     f"Showing today's drain events from the database.")
                else:
                    await redis_client.set(FUEL_DRAIN_TS_KEY, str(time.time()))
                    async with httpx.AsyncClient(timeout=60) as client:
                        data, msg = await fuel_post(
                            client, f"{FUEL_BASE}?token=getFuelEvents",
                            {"vehicle_no": key, "date": now_ist.strftime("%d-%m-%Y"),
                             "event_type": "drain", "project_id": FUEL_PROJECT_ID},
                        )
                    if data is None:
                        use_db = True
                        fd["message"] = f"Drain data not available from GPS ({msg[:100]}). Showing today's drain events from the database."
                    else:
                        fd["source"] = "live"
                        for vd in data.get("data") or []:
                            if normalize_vehicle_number(vd.get("vehicle_no")) != key:
                                continue
                            for ev in vd.get("fuel_data") or []:
                                if str(ev.get("event_type", "")).lower() != "drain":
                                    continue
                                st = fuel_parse_event_time(ev.get("event_start_time"))
                                fd["events"].append({
                                    "event_start": fuel_fmt_dt(st) if st else ev.get("event_start_time"),
                                    "event_end": ev.get("event_end_time"),
                                    "drain_liters": fuel_num(ev.get("value")),
                                    "location": ev.get("location"),
                                })
                        if not fd["events"]:
                            fd["message"] = "No fuel drain today for this vehicle"

            if use_db:
                fd["source"] = "db"
                day_start = now_ist.replace(hour=0, minute=0, second=0, microsecond=0)
                rows = await database2.fetch_all(
                    """SELECT event_time, drain_liters, location FROM fuel_alerts
                       WHERE alert_type = 'FUEL_DRAIN'
                         AND UPPER(REPLACE(REPLACE(REPLACE(ambulance_no, '-', ''), ' ', ''), '.', '')) = :amb
                         AND created_at >= :ds
                       ORDER BY event_time DESC NULLS LAST""",
                    {"amb": key, "ds": day_start},
                )
                for r in rows:
                    fd["events"].append({
                        "event_start": fuel_fmt_dt(r["event_time"]),
                        "event_end": None,
                        "drain_liters": to_float(r["drain_liters"]),
                        "location": r["location"],
                    })
            result["fuel_drain"] = fd

        return result

    except Exception as e:
        fuel_logger.exception(f"fuel_ambulance_status FAILED: {e}")
        return {"status": "error", "message": str(e)}
################################################################################################

################################################################################################
# /api/dashboard_new  (today | month | all)
#   - Incident (central_alerts), Denied (denial_escalation_master), Fuel (fuel_alerts)
#   - Teeno ke date filter ek jaise (DB ka CURRENT_DATE), system_type ka filter hata diya
# Purana dashboard_new function hata ke ye paste karo.
################################################################################################
@app.get("/api/dashboard_new")
async def dashboard_alerts_overview_new(
    range: Optional[str] = Query("today", enum=["today", "month", "all"])
):
    # ---------- date filters (teeno table par same tareeka) ----------
    date_filter = get_date_filter(range)          # central_alerts (created_date)
    if range == "today":
        denial_date_filter = "DATE(added_date) = CURRENT_DATE"
        fuel_date_filter = "DATE(created_at) = CURRENT_DATE"
    elif range == "month":
        denial_date_filter = "DATE_TRUNC('month', added_date) = DATE_TRUNC('month', CURRENT_DATE)"
        fuel_date_filter = "DATE_TRUNC('month', created_at) = DATE_TRUNC('month', CURRENT_DATE)"
    else:
        denial_date_filter = "1=1"
        fuel_date_filter = "1=1"

    # ---------- Incident alerts (central_alerts) ----------
    incident_total_row = await database2.fetch_one(f"""
        SELECT COUNT(*) AS total
        FROM public.central_alerts
        WHERE is_deleted = false
        AND {date_filter}
    """)
    incident_total = int(incident_total_row["total"] or 0) if incident_total_row else 0

    incident_escalated_row = await database2.fetch_one(f"""
        SELECT COUNT(*) AS total
        FROM public.central_alerts
        WHERE is_deleted = false
        AND escalate_status = '2'
        AND {date_filter}
    """)
    incident_escalated = int(incident_escalated_row["total"] or 0) if incident_escalated_row else 0

    incident_sev_rows = await database2.fetch_all(f"""
        SELECT severity, COUNT(*) AS total
        FROM public.central_alerts
        WHERE is_deleted = false
        AND {date_filter}
        GROUP BY severity
    """)

    # ---------- Denied alerts (denial_escalation_master) ----------
    denial_total_row = await database2.fetch_one(f"""
        SELECT COUNT(DISTINCT call_id) AS total
        FROM public.denial_escalation_master
        WHERE (is_deleted = FALSE OR is_deleted IS NULL)
        AND {denial_date_filter}
    """)
    denied_total = int(denial_total_row["total"] or 0) if denial_total_row else 0

    denial_escalated_row = await database2.fetch_one(f"""
        SELECT COUNT(DISTINCT call_id) AS total
        FROM public.denial_escalation_master
        WHERE (is_deleted = FALSE OR is_deleted IS NULL)
        AND escalate_status = '2'
        AND {denial_date_filter}
    """)
    denied_escalated = int(denial_escalated_row["total"] or 0) if denial_escalated_row else 0

    denial_sev_rows = await database2.fetch_all(f"""
        SELECT severity, COUNT(*) AS total
        FROM (
            SELECT DISTINCT ON (call_id) call_id, severity
            FROM public.denial_escalation_master
            WHERE (is_deleted = FALSE OR is_deleted IS NULL)
            AND {denial_date_filter}
            ORDER BY call_id, added_date DESC
        ) t
        GROUP BY severity
    """)

    # ---------- Fuel alerts (fuel_alerts: level + drain) ----------
    fuel_row = await database2.fetch_one(f"""
        SELECT COUNT(*) AS total,
               COUNT(*) FILTER (WHERE escalate_status = '2') AS escalated
        FROM public.fuel_alerts
        WHERE {fuel_date_filter}
    """)
    fuel_total = int(fuel_row["total"] or 0) if fuel_row else 0
    fuel_escalated = int(fuel_row["escalated"] or 0) if fuel_row else 0

    fuel_sev_rows = await database2.fetch_all(f"""
        SELECT severity, COUNT(*) AS total
        FROM public.fuel_alerts
        WHERE {fuel_date_filter}
        GROUP BY severity
    """)

    # ---------- severity timeline (teeno ko severity ke hisaab se jod ke) ----------
    sev_map = {}

    def _add(rows, field):
        for r in rows:
            sev = (r["severity"] or "UNKNOWN").upper()
            entry = sev_map.setdefault(
                sev, {"severity": sev, "total": 0, "incident_alerts": 0, "denied_alerts": 0, "fuel_alerts": 0}
            )
            entry[field] += int(r["total"] or 0)

    _add(incident_sev_rows, "incident_alerts")
    _add(denial_sev_rows, "denied_alerts")
    _add(fuel_sev_rows, "fuel_alerts")

    for e in sev_map.values():
        e["total"] = e["incident_alerts"] + e["denied_alerts"] + e["fuel_alerts"]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    severity_data = sorted(sev_map.values(), key=lambda x: (order.get(x["severity"], 99), x["severity"]))

    return {
        "total_alerts": {
            "total": incident_total + denied_total + fuel_total,
            "incident_alerts": incident_total,
            "denied_alerts": denied_total,
            "fuel_alerts": fuel_total,
        },
        "escalated_alerts": {
            "total": incident_escalated + denied_escalated + fuel_escalated,
            "incident_alerts": incident_escalated,
            "denied_alerts": denied_escalated,
            "fuel_alerts": fuel_escalated,
        },
        "severity_timeline": severity_data,
    }