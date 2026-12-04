"""Elastic Security detection rules for uploaded drone and UAV testbed logs."""
from __future__ import annotations

import hashlib
import hmac
import csv
import ipaddress
import io
import json
import logging
import math
import os
import random
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import uvicorn
from elasticsearch import Elasticsearch, helpers
from elasticsearch.exceptions import ConflictError
from fastapi import Body, FastAPI, HTTPException, Query, Request

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("drone-siem")
ES_URL = os.getenv("ES_URL", "http://localhost:9200")
ES_USER = os.getenv("ES_USERNAME", "elastic")
ES_PASSWORD = os.environ["ES_PASSWORD"]
ES_CA_CERT = os.getenv("ES_CA_CERT")
TELEMETRY = "drone-telemetry-v1"
ALERTS = "drone-alerts-v1"
DRONE_REGISTRY = "drone-registry-v1"
SECURITY_ALERTS = ".alerts-security.alerts-default"
KIBANA_URL = os.getenv("KIBANA_URL", "http://kibana:5601").rstrip("/")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() in ("1", "true", "yes")
AI_AUTO_ANALYZE = os.getenv("AI_AUTO_ANALYZE", "false").lower() in ("1", "true", "yes")
RULES_READY = False
REPORT_DIR = Path(os.getenv("REPORT_DIR", "reports"))
AI_INTERVAL = max(10, int(os.getenv("AI_INTERVAL_SECONDS", "60")))
INGEST_API_KEY = os.getenv("INGEST_API_KEY", "").strip()
LIVE_SOURCES = ["uploaded", "simulated_live", "live"]
SIMULATOR_LOCK = threading.Lock()
SIMULATOR = {"running": False, "generated": 0, "started_at": None, "last_event_at": None}
SIMULATOR_STOP = threading.Event()
SIMULATOR_THREAD: threading.Thread | None = None
MAVLINK_ENABLED = os.getenv("MAVLINK_ENABLED", "true").lower() in ("1", "true", "yes")
MAVLINK_UDP_PORT = int(os.getenv("MAVLINK_UDP_PORT", "14560"))
MAVLINK_LOCK = threading.Lock()
MAVLINK_STATUS = {"enabled": MAVLINK_ENABLED, "listening": False, "port": MAVLINK_UDP_PORT,
                  "last_packet_at": None, "vehicles": 0, "error": ""}
DRONE_PROFILE_LOCK = threading.Lock()
DRONE_PROFILES_BY_ID: dict[str, dict] = {}
MAVLINK_PROFILES_BY_SYSID: dict[int, dict] = {}

es_options = {"basic_auth": (ES_USER, ES_PASSWORD), "request_timeout": 10,
             "max_retries": 5, "retry_on_timeout": True}
if ES_CA_CERT:
    es_options["ca_certs"] = ES_CA_CERT
es = Elasticsearch(ES_URL, **es_options)
last_ai = 0.0
api = FastAPI(title="Drone SIEM API", docs_url=None, redoc_url=None)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def setup_indices() -> None:
    mappings = {
        "dynamic": "strict",
        "properties": {
            "@timestamp": {"type": "date"}, "ingested_at": {"type": "date"}, "event_id": {"type": "keyword"},
            "drone_id": {"type": "keyword"}, "scenario": {"type": "keyword"},
            "data_source": {"type": "keyword"}, "dataset_source": {"type": "keyword"},
            "dataset_class": {"type": "keyword"}, "source_protocol": {"type": "keyword"},
            "manufacturer": {"type": "keyword"}, "model": {"type": "keyword"},
            "autopilot": {"type": "keyword"}, "vehicle_type": {"type": "keyword"},
            "mavlink_system_id": {"type": "integer"}, "mavlink_component_id": {"type": "integer"},
            "truth_label": {"type": "keyword"}, "simulated": {"type": "boolean"},
            "event_type": {"type": "keyword"}, "severity": {"type": "keyword"},
            "message": {"type": "text"}, "gps": {"properties": {
                "lat": {"type": "float"}, "lon": {"type": "float"}, "integrity_ok": {"type": "boolean"},
                "fix_type": {"type": "integer"},
                "jump_m": {"type": "float"}}},
            "signal": {"properties": {"strength": {"type": "integer"}, "jammed": {"type": "boolean"},
                "mavlink_rssi": {"type": "integer"}, "mavlink_remrssi": {"type": "integer"},
                "txbuf_percent": {"type": "integer"}}},
            "link": {"properties": {"quality": {"type": "integer"}, "connected": {"type": "boolean"}}},
            "control": {"properties": {"command_authorized": {"type": "boolean"}, "flight_mode": {"type": "keyword"}}},
            "flight": {"properties": {"altitude_m": {"type": "float"}, "speed_m_s": {"type": "float"}, "battery_percent": {"type": "integer"}}},
            "geofence": {"properties": {"breached": {"type": "boolean"}}},
            "auth": {"properties": {"result": {"type": "keyword"}, "source": {"type": "ip"}}},
            "rule_id": {"type": "keyword"}, "rule_name": {"type": "keyword"},
            "risk_score": {"type": "integer"}, "evidence": {"type": "object", "enabled": False},
            "status": {"type": "keyword"}, "summary": {"type": "text"},
            "recommendations": {"type": "text"}, "ai_generated": {"type": "boolean"},
            "analyst_disposition": {"type": "keyword"}, "reviewed_at": {"type": "date"},
            "alert_id": {"type": "keyword"},
            "raw": {"type": "object", "enabled": False},
        },
    }
    for index in (TELEMETRY, ALERTS):
        if not es.indices.exists(index=index):
            es.indices.create(index=index, mappings=mappings)
        else:
            es.indices.put_mapping(index=index, properties=mappings["properties"])
    registry = {"dynamic": "strict", "properties": {
        "drone_id": {"type": "keyword"}, "manufacturer": {"type": "keyword"},
        "model": {"type": "keyword"}, "protocol": {"type": "keyword"},
        "mavlink_system_id": {"type": "integer"}, "created_at": {"type": "date"},
        "updated_at": {"type": "date"}}}
    if not es.indices.exists(index=DRONE_REGISTRY):
        es.indices.create(index=DRONE_REGISTRY, mappings=registry)
    else:
        es.indices.put_mapping(index=DRONE_REGISTRY, properties=registry["properties"])


def elastic_detection_rules() -> list[dict]:
    common = {"type": "query", "index": [TELEMETRY], "language": "kuery",
              "from": "now-15m", "interval": "1m", "to": "now", "enabled": True,
              "tags": ["AeroSentinel", "UAV", "telemetry"], "false_positives": []}
    live = "(data_source: uploaded or data_source: simulated_live or data_source: live)"
    rules = [
        ("aerosentinel-gps-integrity", "GPS integrity failure", f"{live} and gps.integrity_ok: false", 95, "critical"),
        ("aerosentinel-gps-jump", "Implausible GPS position jump", f"{live} and gps.jump_m >= 500", 90, "high"),
        ("aerosentinel-signal-jamming", "Possible command link interference", f"{live} and (signal.jammed: true or signal.strength <= 20 or link.quality <= 20)", 85, "high"),
        ("aerosentinel-link-loss", "Command link lost", f"{live} and link.connected: false", 88, "high"),
        ("aerosentinel-unauthorized-command", "Unapproved control command", f"{live} and control.command_authorized: false", 96, "critical"),
        ("aerosentinel-geofence", "Geofence boundary violation", f"{live} and geofence.breached: true", 72, "high"),
        ("aerosentinel-flight-controller-status", "Critical flight controller status",
         'data_source: "live" and event_type: "flight_controller_status" and severity: ("emergency" or "alert" or "critical")',
         92, "critical"),
        ("aerosentinel-benchmark-dos", "UAV testbed labeled DoS traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: ("DoS" or "DoS attack")', 90, "high"),
        ("aerosentinel-benchmark-replay", "UAV testbed labeled replay traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "Replay"', 90, "high"),
        ("aerosentinel-benchmark-evil-twin", "UAV testbed labeled evil twin traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "evil_twin"', 95, "critical"),
        ("aerosentinel-benchmark-fdi", "UAV testbed labeled false data injection", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "FDI"', 95, "critical"),
    ]
    return [{**common, "rule_id": rule_id, "name": name, "description":
             "AeroSentinel managed Elastic Security rule. Evaluates normalized telemetry from imports, simulation, or authorized live adapters. A match is an investigation signal, not proof of an attack.",
             "query": query, "risk_score": score, "severity": severity}
            for rule_id, name, query, score, severity in rules]


def provision_elastic_rules() -> bool:
    headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}
    auth = (ES_USER, ES_PASSWORD)
    try:
        response = requests.post(f"{KIBANA_URL}/api/detection_engine/index", headers=headers,
                                 auth=auth, timeout=20)
        response.raise_for_status()
        for rule in elastic_detection_rules():
            response = requests.post(f"{KIBANA_URL}/api/detection_engine/rules", json=rule,
                                     headers=headers, auth=auth, timeout=30)
            if response.status_code == 409:
                response = requests.put(f"{KIBANA_URL}/api/detection_engine/rules", json=rule,
                                        headers=headers, auth=auth, timeout=30)
                response.raise_for_status()
                LOG.info("Updated Elastic Security rule: %s", rule["rule_id"])
                continue
            response.raise_for_status()
            LOG.info("Created Elastic Security rule: %s", rule["rule_id"])
        return True
    except requests.RequestException as exc:
        detail = getattr(getattr(exc, "response", None), "text", str(exc))
        LOG.error("Could not provision Elastic Security rules: %s", detail[:1200])
        return False


def _nested(record: dict, parent: str, key: str, *aliases: str):
    child = record.get(parent)
    for alias in aliases:
        if alias in record and record[alias] not in (None, ""):
            return record[alias]
    if f"{parent}.{key}" in record and record[f"{parent}.{key}"] not in (None, ""):
        return record[f"{parent}.{key}"]
    if isinstance(child, dict):
        if key in child and child[key] not in (None, ""):
            return child[key]
        if f"{parent}.{key}" in record:
            return record[f"{parent}.{key}"]
    return None


def _boolean(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ("true", "1", "yes", "y", "on", "connected", "valid"):
        return True
    if normalized in ("false", "0", "no", "n", "off", "disconnected", "invalid", "failed"):
        return False
    return None


def _number(value, integer=False):
    if value is None or value == "":
        return None
    try:
        return int(float(value)) if integer else float(value)
    except (ValueError, TypeError):
        return None


def normalize_imported(record: dict, ordinal: int) -> dict:
    if not isinstance(record, dict):
        raise ValueError(f"السجل رقم {ordinal} ليس كائن JSON.")
    gps = {key: value for key, value in {
        "lat": _number(_nested(record, "gps", "lat", "gps_lat", "latitude")),
        "lon": _number(_nested(record, "gps", "lon", "gps_lon", "longitude")),
        "integrity_ok": _boolean(_nested(record, "gps", "integrity_ok", "gps_integrity_ok")),
        "jump_m": _number(_nested(record, "gps", "jump_m", "gps_jump_m", "position_jump_m")),
    }.items() if value is not None}
    signal = {key: value for key, value in {
        "strength": _number(_nested(record, "signal", "strength", "signal_strength"), True),
        "jammed": _boolean(_nested(record, "signal", "jammed", "signal_jammed", "jammed")),
    }.items() if value is not None}
    link = {key: value for key, value in {
        "quality": _number(_nested(record, "link", "quality", "link_quality"), True),
        "connected": _boolean(_nested(record, "link", "connected", "link_connected")),
    }.items() if value is not None}
    control = {key: value for key, value in {
        "command_authorized": _boolean(_nested(record, "control", "command_authorized", "command_authorized")),
        "flight_mode": _nested(record, "control", "flight_mode", "flight_mode"),
    }.items() if value is not None}
    flight = {key: value for key, value in {
        "altitude_m": _number(_nested(record, "flight", "altitude_m", "altitude_m", "altitude")),
        "speed_m_s": _number(_nested(record, "flight", "speed_m_s", "speed_m_s", "speed")),
        "battery_percent": _number(_nested(record, "flight", "battery_percent", "battery_percent", "battery"), True),
    }.items() if value is not None}
    geofence_value = _boolean(_nested(record, "geofence", "breached", "geofence_breached"))
    auth_result = _nested(record, "auth", "result", "auth_result", "authentication_result")
    auth = {"result": str(auth_result).lower()} if auth_result is not None else {}
    source_ip = _nested(record, "auth", "source", "source_ip", "auth_source")
    if source_ip:
        try:
            auth["source"] = str(ipaddress.ip_address(str(source_ip)))
        except ValueError:
            pass
    if auth_result is None and any(token in str(record.get("event_type", "")).lower()
                                   for token in ("authentication_failure", "auth_failed", "login_failed")):
        auth["result"] = "failed"
    return {
        "@timestamp": str(record.get("@timestamp") or record.get("timestamp") or record.get("time") or now()),
        "ingested_at": now(),
        "data_source": "uploaded",
        "event_id": hashlib.sha256(f"uploaded-{time.time_ns()}-{ordinal}".encode()).hexdigest(),
        "drone_id": str(record.get("drone_id") or record.get("device_id") or record.get("vehicle_id") or "UNKNOWN"),
        "scenario": str(record.get("scenario") or "uploaded"),
        "source_protocol": str(record.get("source_protocol") or record.get("protocol") or "file"),
        "truth_label": str(record.get("truth_label") or ""),
        "simulated": bool(record.get("simulated", False)),
        "dataset_source": str(record.get("dataset_source") or ""),
        "dataset_class": str(record.get("dataset_class") or record.get("class") or ""),
        "event_type": str(record.get("event_type") or record.get("event") or "telemetry").lower(),
        "severity": str(record.get("severity") or "info").lower(),
        "message": str(record.get("message") or record.get("description") or "Imported telemetry record"),
        "gps": gps, "signal": signal, "link": link, "control": control, "flight": flight,
        "geofence": {"breached": geofence_value} if geofence_value is not None else {},
        "auth": auth, "raw": record,
    }


def parse_log_file(filename: str, content: bytes) -> list[dict]:
    suffix = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=415, detail="الملف لازم يكون نصًا بصيغة UTF-8؛ الصيغ الثنائية تحتاج محولًا خاصًا.") from exc
    try:
        if suffix == "csv":
            records = list(csv.DictReader(io.StringIO(text)))
        elif suffix in ("json", "jsonl", "ndjson", "txt"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and not any(key in parsed for key in ("event_type", "event", "message")):
                    records = next((parsed[key] for key in ("events", "logs", "records") if isinstance(parsed.get(key), list)), parsed)
                else:
                    records = parsed
                if isinstance(records, dict):
                    records = [records]
            except json.JSONDecodeError:
                records = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            raise HTTPException(status_code=415, detail="الصيغ المدعومة حاليًا: JSON وJSONL وCSV.")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"تعذر قراءة JSON في السطر {exc.lineno}.") from exc
    if not isinstance(records, list) or not records:
        raise HTTPException(status_code=400, detail="الملف لا يحتوي على سجلات.")
    if len(records) > 5000:
        raise HTTPException(status_code=413, detail="الحد الأقصى 5000 سجل في الملف الواحد.")
    try:
        return [normalize_imported(item, index + 1) for index, item in enumerate(records)]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def normalize_security_alert(hit: dict) -> dict:
    source = hit.get("_source", {})
    rule = source.get("kibana", {}).get("alert", {}).get("rule", {})
    event_ids = _alert_event_ids(source)
    event = source.get("event") if isinstance(source.get("event"), dict) else {}
    original_id = source.get("event_id") or event.get("id") or next(iter(event_ids), "")
    evidence = [{"event_id": original_id or hit.get("_id", ""),
                 "drone_id": source.get("drone_id", "UNKNOWN"),
                 "timestamp": source.get("@timestamp", ""),
                 "event_type": source.get("event_type", "telemetry"),
                 "message": source.get("message", "") }]
    name = source.get("kibana.alert.rule.name") or rule.get("name", "Elastic Security detection")
    rule_id = source.get("kibana.alert.rule.rule_id") or rule.get("rule_id", "ELASTIC")
    risk_score = source.get("kibana.alert.risk_score")
    if risk_score is None:
        risk_score = source.get("kibana.alert.rule.risk_score", 50)
    workflow_status = source.get("kibana.alert.workflow_status") or source.get("kibana.alert.status") or "open"
    return {"id": hit.get("_id"), "@timestamp": source.get("@timestamp"),
            "drone_id": source.get("drone_id", "UNKNOWN"),
            "rule_id": rule_id, "rule_name": name,
            "risk_score": risk_score,
            "status": workflow_status,
            "data_source": source.get("data_source", "unknown"),
            "truth_label": source.get("truth_label", ""), "simulated": source.get("simulated", False),
            "summary": source.get("kibana.alert.reason") or source.get("kibana", {}).get("alert", {}).get("reason", f"{name}: سجل طابق قاعدة Elastic."),
            "recommendations": "", "ai_generated": False, "evidence": evidence}


def analyze_alert(alert_id: str) -> dict:
    try:
        hit = es.get(index=SECURITY_ALERTS, id=alert_id)
        alert = normalize_security_alert(hit)
        evidence = alert["evidence"]
        prompt = ("You are a defensive SOC analyst. Analyze only the supplied UAV telemetry evidence. "
                  "Do not claim certainty beyond evidence. Return concise JSON with summary, confidence (low/medium/high), "
                  "evidence, and 3 safe defensive recommendations. Alert: " + json.dumps(evidence))
        response = requests.post(f"{OLLAMA_URL}/api/chat", json={"model": OLLAMA_MODEL, "stream": False,
            "format": "json", "messages": [{"role": "user", "content": prompt}]}, timeout=240)
        response.raise_for_status()
        answer = json.loads(response.json()["message"]["content"])
        recommendations = answer.get("recommendations", [])
        if isinstance(recommendations, str):
            recommendations = [recommendations]
        report = f"# {alert['rule_name']}\n\n" + json.dumps(answer, ensure_ascii=False, indent=2) + "\n"
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        (REPORT_DIR / f"{alert_id}.md").write_text(report, encoding="utf-8")
        es.index(index=ALERTS, id=f"ai-{alert_id}", document={
            "@timestamp": now(), "event_id": alert_id, "alert_id": alert_id,
            "drone_id": alert["drone_id"], "rule_id": alert["rule_id"],
            "rule_name": alert["rule_name"], "risk_score": alert["risk_score"],
            "status": alert["status"], "summary": str(answer.get("summary", alert["summary"])),
            "recommendations": "\n".join(map(str, recommendations)), "ai_generated": True,
            "evidence": evidence, "data_source": "uploaded"})
        return {"alert_id": alert_id, "summary": answer.get("summary", alert["summary"]),
                "confidence": answer.get("confidence", "غير محدد"), "recommendations": recommendations,
                "evidence": answer.get("evidence", [])}
    except requests.RequestException as exc:
        LOG.info("Local AI is unavailable or still loading: %s", exc)
        raise HTTPException(status_code=503, detail="Ollama غير جاهز. شغّل النموذج المحلي ثم أعد المحاولة.") from exc
    except (ValueError, KeyError, TypeError) as exc:
        LOG.warning("Could not parse AI response: %s", exc)
        raise HTTPException(status_code=502, detail="Ollama أعاد استجابة غير مفهومة.") from exc


def _simulation_event(sequence: int) -> dict:
    scenarios = ["normal", "normal", "normal", "benign_signal_drop", "gps_integrity_failure",
                 "signal_interference", "link_loss", "unapproved_command", "geofence_breach"]
    scenario = scenarios[(sequence - 1) % len(scenarios)]
    truth = "attack_scenario" if scenario in {"gps_integrity_failure", "signal_interference", "link_loss",
                                                "unapproved_command", "geofence_breach"} else "benign"
    record = {
        "drone_id": f"SIM-UAV-{((sequence - 1) % 3) + 1:02d}",
        "timestamp": now(), "event_type": "flight_telemetry", "scenario": scenario,
        "source_protocol": "simulator", "truth_label": truth, "simulated": True,
        "message": "محاكاة تعليمية لقياسات طيران. ليست بيانات من طائرة حقيقية.",
        "gps": {"lat": 30.0444 + ((sequence % 18) * 0.0001),
                "lon": 31.2357 + ((sequence % 18) * 0.0001), "integrity_ok": True, "jump_m": 8},
        "signal": {"strength": 82, "jammed": False},
        "link": {"quality": 88, "connected": True},
        "control": {"command_authorized": True, "flight_mode": "AUTO"},
        "geofence": {"breached": False},
        "flight": {"altitude_m": 82.0 + (sequence % 10), "speed_m_s": 12.5, "battery_percent": max(15, 96 - (sequence % 80))},
    }
    if scenario == "gps_integrity_failure":
        record["gps"].update(integrity_ok=False, jump_m=540)
    elif scenario == "benign_signal_drop":
        record["signal"].update(strength=17, jammed=False)
        record["message"] = "محاكاة هبوط عادي في الإشارة. القاعدة ستطلق تنبيهًا بسبب حد القوة."
    elif scenario == "signal_interference":
        record["signal"].update(strength=14, jammed=True)
        record["link"].update(quality=12)
    elif scenario == "link_loss":
        record["link"].update(connected=False, quality=0)
    elif scenario == "unapproved_command":
        record["control"].update(command_authorized=False, flight_mode="UNKNOWN")
        record["event_type"] = "control_command"
    elif scenario == "geofence_breach":
        record["geofence"].update(breached=True)
    event = normalize_imported(record, sequence)
    event["data_source"] = "simulated_live"
    event["event_id"] = hashlib.sha256(f"sim-{time.time_ns()}-{sequence}".encode()).hexdigest()
    return event


def _simulation_worker() -> None:
    sequence = 0
    try:
        while not SIMULATOR_STOP.is_set():
            sequence += 1
            event = _simulation_event(sequence)
            try:
                es.index(index=TELEMETRY, id=event["event_id"], document=event, refresh="wait_for")
                with SIMULATOR_LOCK:
                    SIMULATOR["generated"] += 1
                    SIMULATOR["last_event_at"] = event["ingested_at"]
            except Exception:
                LOG.exception("Simulator could not write event to Elasticsearch")
                break
            SIMULATOR_STOP.wait(2)
    finally:
        with SIMULATOR_LOCK:
            SIMULATOR["running"] = False


def simulation_status() -> dict:
    with SIMULATOR_LOCK:
        return dict(SIMULATOR)


def _alert_event_ids(source: dict) -> set[str]:
    ids = set()
    event = source.get("event") if isinstance(source.get("event"), dict) else {}
    ancestors = source.get("kibana.alert.ancestors") or source.get("kibana", {}).get("alert", {}).get("ancestors", [])
    for value in (source.get("event_id"), event.get("id")):
        if value:
            ids.add(str(value))
    for ancestor in ancestors if isinstance(ancestors, list) else []:
        if ancestor.get("id"):
            ids.add(str(ancestor["id"]))
    return ids


def simulation_metrics() -> dict:
    started_at = simulation_status().get("started_at")
    if not started_at:
        return {"evaluated": 0, "pending": 0, "true_positive": 0, "false_positive": 0,
                "false_negative": 0, "precision": None, "recall": None,
                "basis": "current simulation run only"}
    events = es.search(index=TELEMETRY, query={"bool": {"filter": [
        {"term": {"data_source": "simulated_live"}},
        {"range": {"ingested_at": {"gte": started_at}}}] }}, size=5000,
        sort=[{"ingested_at": "desc"}])["hits"]["hits"]
    alerts = es.search(index=SECURITY_ALERTS, query={"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}},
                       size=1000, sort=[{"@timestamp": "desc"}])["hits"]["hits"]
    alerted_ids: set[str] = set()
    for hit in alerts:
        alerted_ids.update(_alert_event_ids(hit.get("_source", {})))
    pending, evaluated, true_positive, false_positive, false_negative = 0, 0, 0, 0, 0
    event_ids = set()
    cutoff = time.time() - 75
    for hit in events:
        source = hit.get("_source", {})
        event_id = str(source.get("event_id") or hit.get("_id"))
        event_ids.add(event_id)
        stamp = source.get("ingested_at") or source.get("@timestamp")
        try:
            event_time = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
        except (AttributeError, ValueError):
            continue
        if event_time > cutoff:
            pending += 1
            continue
        evaluated += 1
        matched = event_id in alerted_ids or hit.get("_id") in alerted_ids
        is_attack = source.get("truth_label") == "attack_scenario"
        if matched and is_attack:
            true_positive += 1
        elif matched:
            false_positive += 1
        elif is_attack:
            false_negative += 1
    precision = round(true_positive / (true_positive + false_positive), 3) if true_positive + false_positive else None
    recall = round(true_positive / (true_positive + false_negative), 3) if true_positive + false_negative else None
    return {"evaluated": evaluated, "pending": pending, "true_positive": true_positive,
            "false_positive": false_positive, "false_negative": false_negative,
            "precision": precision, "recall": recall, "basis": "simulated ground truth"}


def _index_live_record(record: dict, ordinal: int) -> dict:
    event = normalize_imported(record, ordinal)
    event["data_source"] = "live"
    event["source_protocol"] = str(record.get("source_protocol") or record.get("protocol") or "external-adapter")
    event["simulated"] = False
    event["truth_label"] = ""
    for key in ("autopilot", "vehicle_type", "mavlink_system_id", "mavlink_component_id"):
        if record.get(key) is not None:
            event[key] = record[key]
    with DRONE_PROFILE_LOCK:
        profile = dict(DRONE_PROFILES_BY_ID.get(event["drone_id"], {}))
    if profile:
        event["manufacturer"] = profile.get("manufacturer", "")
        event["model"] = profile.get("model", "")
        if profile.get("protocol") == "mavlink":
            event["source_protocol"] = "mavlink"
    event["event_id"] = hashlib.sha256(
        f"live-{event['drone_id']}-{event['@timestamp']}-{time.time_ns()}-{ordinal}".encode()).hexdigest()
    return event


def mavlink_status() -> dict:
    with MAVLINK_LOCK:
        return dict(MAVLINK_STATUS)


def _cache_drone_profile(profile: dict) -> None:
    with DRONE_PROFILE_LOCK:
        old = DRONE_PROFILES_BY_ID.get(profile["drone_id"])
        if old and old.get("mavlink_system_id") is not None:
            MAVLINK_PROFILES_BY_SYSID.pop(int(old["mavlink_system_id"]), None)
        DRONE_PROFILES_BY_ID[profile["drone_id"]] = dict(profile)
        system_id = profile.get("mavlink_system_id")
        if profile.get("protocol") == "mavlink" and system_id is not None:
            MAVLINK_PROFILES_BY_SYSID[int(system_id)] = dict(profile)


def load_drone_profiles() -> None:
    hits = es.search(index=DRONE_REGISTRY, query={"match_all": {}}, size=1000)["hits"]["hits"]
    for hit in hits:
        _cache_drone_profile(hit["_source"])
    LOG.info("Loaded %s registered drone profiles", len(hits))


@api.post("/api/devices/register")
def api_register_device(payload: dict = Body(...)) -> dict:
    drone_id = str(payload.get("drone_id", "")).strip()
    manufacturer = str(payload.get("manufacturer", "")).strip()
    model = str(payload.get("model", "")).strip()
    protocol = str(payload.get("protocol", "mavlink")).strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", drone_id):
        raise HTTPException(status_code=400, detail="اكتب معرّفًا إنجليزيًا من 1 إلى 64 حرفًا/رقمًا، ويمكن استخدام - _ .")
    if not manufacturer or len(manufacturer) > 80 or not model or len(model) > 100:
        raise HTTPException(status_code=400, detail="اكتب الشركة والموديل (حد أقصى 80/100 حرفًا).")
    if protocol not in ("mavlink", "vendor_sdk", "json_api"):
        raise HTTPException(status_code=400, detail="اختر MAVLink أو موصل SDK/JSON.")
    system_id = payload.get("mavlink_system_id")
    if system_id in (None, ""):
        system_id = None
    else:
        try:
            system_id = int(system_id)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="رقم MAVLink لازم يكون من 1 إلى 255.") from exc
        if not 1 <= system_id <= 255:
            raise HTTPException(status_code=400, detail="رقم MAVLink لازم يكون من 1 إلى 255.")
    if protocol == "mavlink" and system_id is not None:
        with DRONE_PROFILE_LOCK:
            assigned = MAVLINK_PROFILES_BY_SYSID.get(system_id)
            if assigned and assigned.get("drone_id") != drone_id:
                raise HTTPException(status_code=409, detail="رقم MAVLink مسجل لطائرة أخرى.")
    created_at = now()
    if es.exists(index=DRONE_REGISTRY, id=drone_id):
        created_at = es.get(index=DRONE_REGISTRY, id=drone_id)["_source"].get("created_at", created_at)
    profile = {"drone_id": drone_id, "manufacturer": manufacturer, "model": model,
        "protocol": protocol, "mavlink_system_id": system_id,
        "created_at": created_at, "updated_at": now()}
    try:
        es.index(index=DRONE_REGISTRY, id=drone_id, document=profile, refresh="wait_for")
    except Exception as exc:
        raise HTTPException(status_code=503, detail="تعذر حفظ تعريف الطائرة في Elasticsearch.") from exc
    _cache_drone_profile(profile)
    return {"registered": True, "device": profile,
            "message": "حُفظ تعريف الطائرة في Elasticsearch. بيانات الطيران ستظهر بعد توصيل مصدرها."}


def _mavlink_listener() -> None:
    """Read-only MAVLink UDP telemetry receiver. It never sends vehicle commands."""
    if not MAVLINK_ENABLED:
        return
    try:
        from pymavlink import mavutil
        connection = mavutil.mavlink_connection(
            f"udpin:0.0.0.0:{MAVLINK_UDP_PORT}", dialect="ardupilotmega")
        systems: dict[int, dict] = {}
        last_emit: dict[int, float] = {}
        with MAVLINK_LOCK:
            MAVLINK_STATUS.update(listening=True, error="")
        LOG.info("Read-only MAVLink UDP listener ready on port %s", MAVLINK_UDP_PORT)
    except Exception as exc:
        with MAVLINK_LOCK:
            MAVLINK_STATUS.update(listening=False, error=str(exc)[:300])
        LOG.exception("Could not start MAVLink listener")
        return

    autopilots = {3: "ArduPilot", 12: "PX4"}
    vehicle_types = {1: "fixed-wing", 2: "quadrotor", 3: "coaxial", 4: "helicopter",
                     10: "rover", 13: "hexarotor", 14: "octorotor", 15: "tricopter"}
    severity_names = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
    while True:
        try:
            message = connection.recv_match(blocking=False)
            if message is None:
                moment = time.monotonic()
                for system_id, state in systems.items():
                    last_heartbeat = state.get("_last_heartbeat", moment)
                    if state.get("link", {}).get("connected") and moment - last_heartbeat > 10:
                        state["link"]["connected"] = False
                        safe_state = {key: value for key, value in state.items() if not key.startswith("_")}
                        record = {**safe_state, "timestamp": now(), "event_type": "flight_telemetry",
                                  "message": "MAVLink heartbeat missing for more than 10 seconds"}
                        event = _index_live_record(record, system_id)
                        es.index(index=TELEMETRY, id=event["event_id"], document=event, refresh="wait_for")
                time.sleep(0.02)
                continue
            system_id = int(message.get_srcSystem())
            component_id = int(message.get_srcComponent())
            kind = message.get_type()
            with MAVLINK_LOCK:
                MAVLINK_STATUS["last_packet_at"] = now()
            if kind == "HEARTBEAT":
                if int(message.type) == 6:
                    continue
                autopilot = autopilots.get(int(message.autopilot), f"autopilot-{int(message.autopilot)}")
                vehicle_type = vehicle_types.get(int(message.type), f"vehicle-{int(message.type)}")
                with DRONE_PROFILE_LOCK:
                    profile = dict(MAVLINK_PROFILES_BY_SYSID.get(system_id, {}))
                state = systems.setdefault(system_id, {"drone_id": f"MAV-{system_id:03d}",
                    "gps": {}, "signal": {}, "link": {}, "control": {}, "flight": {}})
                state.update(drone_id=profile.get("drone_id", state["drone_id"]),
                    manufacturer=profile.get("manufacturer", state.get("manufacturer", "")),
                    model=profile.get("model", state.get("model", "")),
                    autopilot=autopilot, vehicle_type=vehicle_type,
                    mavlink_system_id=system_id, mavlink_component_id=component_id,
                    source_protocol="mavlink", _last_heartbeat=time.monotonic(),
                    link={**state.get("link", {}), "connected": True})
                try:
                    state["control"]["flight_mode"] = connection.flightmode
                except Exception:
                    pass
                with MAVLINK_LOCK:
                    MAVLINK_STATUS["vehicles"] = len(systems)
            state = systems.get(system_id)
            if state is None:
                continue
            if kind == "GLOBAL_POSITION_INT":
                latitude, longitude = message.lat / 10_000_000, message.lon / 10_000_000
                position_now = time.monotonic()
                previous = state.get("_last_position")
                if previous:
                    old_lat, old_lon, old_time = previous
                    lat1, lat2 = math.radians(old_lat), math.radians(latitude)
                    dlat, dlon = lat2 - lat1, math.radians(longitude - old_lon)
                    arc = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
                    distance = 6_371_000 * 2 * math.asin(min(1, math.sqrt(arc)))
                    elapsed = max(0.1, position_now - old_time)
                    if distance >= 500 and distance / elapsed > 100:
                        state["gps"]["jump_m"] = round(distance, 1)
                    else:
                        state["gps"].pop("jump_m", None)
                state["_last_position"] = (latitude, longitude, position_now)
                state["gps"].update(lat=latitude, lon=longitude)
                state["flight"].update(altitude_m=message.relative_alt / 1000,
                    speed_m_s=round(math.hypot(message.vx, message.vy) / 100, 2))
            elif kind == "GPS_RAW_INT":
                state["gps"]["fix_type"] = int(message.fix_type)
            elif kind in ("SYS_STATUS", "BATTERY_STATUS") and int(message.battery_remaining) >= 0:
                state["flight"]["battery_percent"] = int(message.battery_remaining)
            elif kind == "RADIO_STATUS":
                if int(message.rssi) != 255:
                    state["signal"]["mavlink_rssi"] = int(message.rssi)
                if int(message.remrssi) != 255:
                    state["signal"]["mavlink_remrssi"] = int(message.remrssi)
                if int(message.txbuf) != 255:
                    state["signal"]["txbuf_percent"] = int(message.txbuf)
            elif kind == "STATUSTEXT":
                severity = int(message.severity)
                text_value = message.text.decode("utf-8", "replace") if isinstance(message.text, bytes) else str(message.text)
                record = {"drone_id": state["drone_id"], "timestamp": now(),
                    "event_type": "flight_controller_status",
                    "severity": severity_names[min(max(severity, 0), 7)],
                    "message": text_value.rstrip("\x00"), "source_protocol": "mavlink",
                    "autopilot": state["autopilot"], "vehicle_type": state["vehicle_type"],
                    "mavlink_system_id": system_id, "mavlink_component_id": component_id}
                event = _index_live_record(record, system_id)
                es.index(index=TELEMETRY, id=event["event_id"], document=event, refresh="wait_for")
            moment = time.monotonic()
            if moment - last_emit.get(system_id, 0) >= 2:
                safe_state = {key: value for key, value in state.items() if not key.startswith("_")}
                record = {**safe_state, "timestamp": now(), "event_type": "flight_telemetry",
                          "message": f"Read-only MAVLink telemetry from {state['autopilot']}"}
                event = _index_live_record(record, system_id)
                es.index(index=TELEMETRY, id=event["event_id"], document=event, refresh="wait_for")
                last_emit[system_id] = moment
        except Exception as exc:
            LOG.exception("MAVLink ingest error")
            with MAVLINK_LOCK:
                MAVLINK_STATUS["error"] = str(exc)[:300]
            time.sleep(1)


def ai_reports() -> None:
    global last_ai
    if not AI_ENABLED or not AI_AUTO_ANALYZE or time.monotonic() - last_ai < AI_INTERVAL:
        return
    last_ai = time.monotonic()
    try:
        hits = es.search(index=SECURITY_ALERTS, query={"bool": {"filter": [
            {"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}},
            {"term": {"kibana.alert.workflow_status": "open"}}]}},
            size=5, sort=[{"@timestamp": "asc"}])["hits"]["hits"]
        for hit in hits:
            if es.exists(index=ALERTS, id=f"ai-{hit['_id']}"):
                continue
            try:
                analyze_alert(hit["_id"])
                LOG.info("AI report saved for alert %s", hit["_id"])
            except HTTPException as exc:
                LOG.info("AI report deferred: %s", exc.detail)
                break
    except Exception:
        LOG.exception("Could not load pending AI reports")


@api.get("/api/health")
def api_health() -> dict:
    ollama_ok = False
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=2)
        response.raise_for_status()
        available = {model.get("name") for model in response.json().get("models", [])}
        ollama_ok = OLLAMA_MODEL in available
    except requests.RequestException:
        pass
    return {"elasticsearch": es.ping(), "ollama": ollama_ok, "model": OLLAMA_MODEL,
            "ai_enabled": AI_ENABLED, "generator": simulation_status()["running"],
            "elastic_rules": RULES_READY, "live_ingest_enabled": bool(INGEST_API_KEY),
            "live_simulation": simulation_status(), "mavlink": mavlink_status()}


@api.get("/api/overview")
def api_overview() -> dict:
    try:
        recent = es.count(index=TELEMETRY, query={"bool": {"filter": [
            {"terms": {"data_source": LIVE_SOURCES}}, {"range": {"@timestamp": {"gte": "now-15m"}}}]}})["count"]
        aero_rules = {"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}}
        alert_count = es.count(index=SECURITY_ALERTS, query=aero_rules)["count"]
        open_count = es.count(index=SECURITY_ALERTS, query={"bool": {"filter": [
            aero_rules, {"term": {"kibana.alert.workflow_status": "open"}}]}})["count"]
        high_count = es.count(index=SECURITY_ALERTS, query={"bool": {"filter": [
            aero_rules, {"range": {"kibana.alert.risk_score": {"gte": 80}}}]}})["count"]
        return {"events_15m": recent, "alerts_total": alert_count, "alerts_open": open_count,
                "high_risk": high_count, "updated_at": now()}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.get("/api/events")
def api_events(limit: int = Query(default=50, ge=1, le=200)) -> list[dict]:
    try:
        hits = es.search(index=TELEMETRY, query={"terms": {"data_source": LIVE_SOURCES}}, size=limit,
                         sort=[{"ingested_at": "desc"}, {"@timestamp": "desc"}])["hits"]["hits"]
        return [{"id": h["_id"], **h["_source"]} for h in hits]
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.get("/api/devices")
def api_devices(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    try:
        result = es.search(index=TELEMETRY, query={"range": {"ingested_at": {"gte": "now-24h"}}}, size=0,
            aggs={"devices": {"terms": {"field": "drone_id", "size": limit},
                "aggs": {"latest": {"top_hits": {"size": 1, "sort": [{"ingested_at": "desc"}]}}}}})
        latest = {}
        now_epoch = time.time()
        for bucket in result["aggregations"]["devices"]["buckets"]:
            hit = bucket["latest"]["hits"]["hits"][0]
            source = hit.get("_source", {})
            drone_id = source.get("drone_id")
            if not drone_id or drone_id == "UNKNOWN" or drone_id in latest:
                continue
            stamp = source.get("ingested_at") or source.get("@timestamp")
            try:
                seen = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
            except (AttributeError, ValueError):
                seen = 0
            latest[drone_id] = {"drone_id": drone_id, "source": source.get("data_source"),
                "protocol": source.get("autopilot") or source.get("source_protocol"),
                "manufacturer": source.get("manufacturer", ""), "model": source.get("model", ""),
                "autopilot": source.get("autopilot"), "last_seen": stamp,
                "connected": now_epoch - seen <= 15, "gps": source.get("gps", {}),
                "flight": source.get("flight", {}), "signal": source.get("signal", {}),
                "simulated": source.get("simulated", False), "registered": False}
        with DRONE_PROFILE_LOCK:
            profiles = [dict(profile) for profile in DRONE_PROFILES_BY_ID.values()]
        for profile in profiles:
            drone_id = profile["drone_id"]
            if drone_id in latest:
                latest[drone_id].update(manufacturer=profile.get("manufacturer", ""),
                    model=profile.get("model", ""), registered=True,
                    protocol=profile.get("protocol", latest[drone_id].get("protocol")))
            else:
                latest[drone_id] = {"drone_id": drone_id, "source": "registered",
                    "protocol": profile.get("protocol"), "manufacturer": profile.get("manufacturer", ""),
                    "model": profile.get("model", ""), "mavlink_system_id": profile.get("mavlink_system_id"),
                    "last_seen": None, "connected": False, "gps": {}, "flight": {}, "signal": {},
                    "simulated": False, "registered": True}
        return list(latest.values())[:limit]
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.get("/api/simulation")
def api_simulation_status() -> dict:
    return simulation_status()


@api.post("/api/simulation/start")
def api_simulation_start() -> dict:
    global SIMULATOR_THREAD
    with SIMULATOR_LOCK:
        if SIMULATOR.get("running"):
            return dict(SIMULATOR)
        SIMULATOR_STOP.clear()
        SIMULATOR.update(running=True, generated=0, started_at=now(), last_event_at=None)
        SIMULATOR_THREAD = threading.Thread(target=_simulation_worker, name="telemetry-simulator", daemon=True)
        SIMULATOR_THREAD.start()
    return simulation_status()


@api.post("/api/simulation/stop")
def api_simulation_stop() -> dict:
    SIMULATOR_STOP.set()
    with SIMULATOR_LOCK:
        SIMULATOR["running"] = False
    return simulation_status()


@api.get("/api/simulation/metrics")
def api_simulation_metrics() -> dict:
    try:
        return simulation_metrics()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="تعذر حساب نتائج المحاكاة من Elastic.") from exc


@api.get("/api/connector")
def api_connector_info() -> dict:
    return {"url": "/api/live/telemetry", "method": "POST", "auth": "Authorization: Bearer <INGEST_API_KEY>",
            "enabled": bool(INGEST_API_KEY), "max_records_per_request": 100,
            "max_bytes": 2 * 1024 * 1024, "protocol": "normalized JSON; device-specific adapters required",
            "example": {"drone_id": "YOUR-DEVICE-ID", "timestamp": now(), "source_protocol": "your-adapter",
                "event_type": "flight_telemetry", "gps": {"lat": 30.04, "lon": 31.23, "integrity_ok": True},
                "signal": {"strength": 82, "jammed": False}, "link": {"quality": 90, "connected": True},
                "control": {"command_authorized": True}, "geofence": {"breached": False},
                "flight": {"altitude_m": 80, "speed_m_s": 12, "battery_percent": 95}}}


@api.post("/api/live/telemetry")
async def api_live_telemetry(request: Request) -> dict:
    if not INGEST_API_KEY:
        raise HTTPException(status_code=503, detail="استقبال البث الحي متوقف. أعد تشغيل start.ps1 لإنشاء مفتاح استقبال محلي.")
    authorization = request.headers.get("authorization", "")
    supplied = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(supplied, INGEST_API_KEY):
        raise HTTPException(status_code=401, detail="مفتاح استقبال غير صحيح.")
    content = await request.body()
    if len(content) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="الحد الأقصى لحزمة البث 2 ميجابايت.")
    try:
        parsed = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="أرسل JSON صالحًا.") from exc
    records = parsed if isinstance(parsed, list) else [parsed]
    if not records or len(records) > 100:
        raise HTTPException(status_code=413, detail="أرسل من سجل واحد إلى 100 سجل في كل حزمة.")
    try:
        events = [_index_live_record(record, i + 1) for i, record in enumerate(records)]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        indexed, errors = helpers.bulk(es, [{"_index": TELEMETRY, "_id": e["event_id"], "_source": e} for e in events],
                                       raise_on_error=False, refresh="wait_for")
        if errors:
            raise HTTPException(status_code=400, detail="تعذر فهرسة بعض سجلات البث.")
        return {"accepted": indexed, "data_source": "live", "alerts_created": None,
                "message": "وصلت السجلات. قواعد Elastic Security تفحص البيانات حسب جدولها الزمني."}
    except HTTPException:
        raise
    except Exception as exc:
        LOG.exception("Live telemetry ingestion failed")
        raise HTTPException(status_code=503, detail="تعذر حفظ بيانات البث في Elasticsearch.") from exc


@api.post("/api/ingest")
async def api_ingest(request: Request, filename: str = Query(default="logs.jsonl")) -> dict:
    content = await request.body()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="الحد الأقصى لحجم الملف 10 ميجابايت.")
    records = parse_log_file(filename, content)
    try:
        indexed, errors = helpers.bulk(es, [{"_index": TELEMETRY, "_source": record} for record in records],
                                       raise_on_error=False, refresh="wait_for")
        if errors:
            LOG.error("Bulk import had %d indexing errors: %s", len(errors), errors[:2])
            raise HTTPException(status_code=400, detail="بعض السجلات لم تطابق الحقول المعروفة. راجع صيغة الملف.")
        return {"accepted": indexed, "alerts_created": None,
                "message": f"تم استيراد {indexed} سجل إلى Elasticsearch. قواعد Elastic Security ستفحصها خلال دقيقة؛ بعدها تظهر النتائج في Kibana → Security → Alerts."}
    except HTTPException:
        raise
    except Exception as exc:
        LOG.exception("Log import failed")
        raise HTTPException(status_code=503, detail="تعذر حفظ السجلات في Elasticsearch.") from exc


@api.get("/api/alerts")
def api_alerts(limit: int = Query(default=50, ge=1, le=200)) -> list[dict]:
    try:
        hits = es.search(index=SECURITY_ALERTS, query={"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}}, size=limit,
                         sort=[{"@timestamp": "desc"}])["hits"]["hits"]
        alerts = []
        for hit in hits:
            alert = normalize_security_alert(hit)
            try:
                review = es.get(index=ALERTS, id=f"review-{hit['_id']}")["_source"]
                alert["analyst_disposition"] = review.get("analyst_disposition", "needs_review")
                alert["reviewed_at"] = review.get("reviewed_at")
            except Exception:
                alert["analyst_disposition"] = "needs_review"
            try:
                analysis = es.get(index=ALERTS, id=f"ai-{hit['_id']}")["_source"]
                alert.update(summary=analysis.get("summary", alert["summary"]),
                             recommendations=analysis.get("recommendations", ""), ai_generated=True)
            except Exception:
                pass
            alerts.append(alert)
        return alerts
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.post("/api/alerts/{alert_id}/disposition")
async def api_alert_disposition(alert_id: str, request: Request) -> dict:
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="أرسل قرار المراجعة بصيغة JSON.") from exc
    disposition = str(body.get("disposition", ""))
    allowed = {"true_positive", "false_positive", "needs_review"}
    if disposition not in allowed:
        raise HTTPException(status_code=400, detail="القرار المقبول: true_positive أو false_positive أو needs_review.")
    try:
        if not es.exists(index=SECURITY_ALERTS, id=alert_id):
            raise HTTPException(status_code=404, detail="التنبيه غير موجود.")
        es.index(index=ALERTS, id=f"review-{alert_id}", document={
            "@timestamp": now(), "event_id": alert_id, "alert_id": alert_id,
            "analyst_disposition": disposition, "reviewed_at": now(),
            "data_source": "review", "ai_generated": False})
        return {"alert_id": alert_id, "analyst_disposition": disposition, "reviewed_at": now()}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="تعذر حفظ قرار المراجعة.") from exc


@api.post("/api/alerts/{alert_id}/analyze")
def api_analyze(alert_id: str) -> dict:
    if not AI_ENABLED:
        raise HTTPException(status_code=400, detail="تحليل الذكاء الاصطناعي متوقف في الإعدادات.")
    try:
        return analyze_alert(alert_id)
    except Exception as exc:
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=404, detail="التنبيه غير موجود.") from exc


def main() -> None:
    global RULES_READY
    LOG.info("Waiting for Elasticsearch at %s", ES_URL)
    while True:
        try:
            if es.ping():
                break
        except Exception as exc:  # startup retry
            LOG.info("Elasticsearch is starting: %s", exc)
        time.sleep(5)
    setup_indices()
    load_drone_profiles()
    RULES_READY = provision_elastic_rules()
    threading.Thread(target=lambda: uvicorn.run(api, host="0.0.0.0", port=8000, log_level="warning"), daemon=True).start()
    if MAVLINK_ENABLED:
        threading.Thread(target=_mavlink_listener, name="mavlink-udp-listener", daemon=True).start()
    LOG.info("Ready. Elastic Security evaluates imported, simulated, and authorized live telemetry.")
    while True:
        try:
            ai_reports()
        except Exception:
            LOG.exception("Processing cycle failed; will retry")
        time.sleep(AI_INTERVAL)


if __name__ == "__main__":
    main()
