from __future__ import annotations

import json
import os
from typing import Any


_SCHEMA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "schemas")


def load_schema(name: str) -> dict[str, Any]:
    path = os.path.join(_SCHEMA_DIR, name)
    with open(path, "r", encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError(f"JSON Schema kökü nesne olmalı: {name}")
    return value


def validate_candidate_payload(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict) or set(value) != {"candidates"}:
        raise ValueError("model_1 yanıtı {candidates:[...]} şeklinde olmalıdır.")
    items = value["candidates"]
    if not isinstance(items, list):
        raise ValueError("model_1 candidates alanı dizi olmalıdır.")
    required = {"dosya", "satir_araligi", "aday_acik", "kanit_kodu", "guven_notu"}
    allowed = required | {"rule_id"}
    for index, item in enumerate(items):
        if not isinstance(item, dict) or not required.issubset(item) or not set(item).issubset(allowed):
            raise ValueError(f"model_1 adayı {index + 1} JSON Schema ile uyumlu değil.")
        if any(not isinstance(item[key], str) or not item[key].strip() for key in required):
            raise ValueError(f"model_1 adayı {index + 1} zorunlu alanları boş veya metin dışı.")
    return items


def validate_decision_payload(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, dict) or set(value) != {"decisions"} or not isinstance(value["decisions"], list):
        raise ValueError("model_2 yanıtı {decisions:[...]} şeklinde olmalıdır.")
    required = {"candidate_id", "status", "reason"}
    allowed = required | {"title", "severity", "category", "description", "recommendation", "patch"}
    valid_status = {"confirmed", "false_positive", "needs_review"}
    valid_severity = {"critical", "high", "medium", "low", "info"}
    for index, item in enumerate(value["decisions"]):
        if not isinstance(item, dict) or not required.issubset(item) or not set(item).issubset(allowed):
            raise ValueError(f"model_2 kararı {index + 1} JSON Schema ile uyumlu değil.")
        if any(not isinstance(item.get(key), str) for key in required):
            raise ValueError(f"model_2 kararı {index + 1} zorunlu alanları metin olmalıdır.")
        if item["status"] not in valid_status:
            raise ValueError(f"model_2 kararı {index + 1} geçersiz durum içeriyor.")
        if any(not isinstance(value, str) for key, value in item.items() if key not in required):
            raise ValueError(f"model_2 kararı {index + 1} opsiyonel alanları metin olmalıdır.")
        if "severity" in item and item["severity"] not in valid_severity:
            raise ValueError(f"model_2 kararı {index + 1} geçersiz severity içeriyor.")
    return value["decisions"]
