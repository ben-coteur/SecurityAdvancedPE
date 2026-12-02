"""Validatie van binnenkomende Wazuh-alerts (Mini-SOAR fase 1).

Alleen de velden die de Mini-SOAR gebruikt worden streng gecontroleerd.
Onbekende Wazuh-velden zijn toegestaan en blijven bewaard in raw_json.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Wazuh alert-id = "<epoch>.<offset in alerts.json>", bv. "1794234191.123456"
ALERT_ID_PATTERN = r"^\d{1,12}\.\d{1,20}$"

# Marker die we in eigen testfixtures zetten. Een alert met deze marker
# mag nooit binnenkomen met het Wazuh-token (zie main.py).
FIXTURE_MARKER = "minisoar_fixture"


class _Loose(BaseModel):
    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)


class Rule(_Loose):
    id: str = Field(pattern=r"^\d{1,8}$")
    level: int = Field(ge=0, le=16)
    description: str = Field(default="", max_length=512)
    groups: list[str] = Field(default_factory=list, max_length=64)
    mitre: dict[str, Any] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _id_as_str(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) else v

    @property
    def mitre_ids(self) -> list[str]:
        ids = (self.mitre or {}).get("id") or []
        return [str(i) for i in ids][:32]


class Agent(_Loose):
    id: str = Field(pattern=r"^\d{3,6}$")
    name: str = Field(min_length=1, max_length=128)
    ip: str | None = None

    @field_validator("ip")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        if v is None or v == "any":
            return None
        return str(ipaddress.ip_address(v))


class Manager(_Loose):
    name: str = Field(default="", max_length=128)


class Data(_Loose):
    srcip: str | None = None
    dstuser: str | None = Field(default=None, max_length=128)

    @field_validator("srcip")
    @classmethod
    def _srcip_or_none(cls, v: str | None) -> str | None:
        # Ongeldig bron-IP: alert niet weigeren, wel geen IP gebruiken.
        # De oorspronkelijke waarde blijft zichtbaar in raw_json.
        if v is None:
            return None
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return None


class WazuhAlert(_Loose):
    id: str = Field(pattern=ALERT_ID_PATTERN)
    timestamp: datetime
    rule: Rule
    agent: Agent
    manager: Manager = Field(default_factory=Manager)
    data: Data = Field(default_factory=Data)
    location: str = Field(default="", max_length=256)
    full_log: str = Field(default="", max_length=16384)

    @field_validator("timestamp")
    @classmethod
    def _to_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)

    @property
    def srcip_scope(self) -> str:
        """none / private / public / special. Alleen 'public' komt later in
        aanmerking voor publieke CTI; 10.10.20.50 is 'private'."""
        if not self.data.srcip:
            return "none"
        ip = ipaddress.ip_address(self.data.srcip)
        if ip.is_global:
            return "public"
        if ip.is_private:
            return "private"
        return "special"


def unwrap(payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Een dashboard-export bevat de alert onder _source; alerts.json en de
    Wazuh Integrator niet. Geeft (alert, was_wrapped) terug."""
    src = payload.get("_source")
    if isinstance(src, dict) and "rule" not in payload:
        return src, True
    return payload, False


def parse_alert(payload: dict[str, Any]) -> tuple[WazuhAlert, dict[str, Any], bool]:
    alert_dict, wrapped = unwrap(payload)
    return WazuhAlert.model_validate(alert_dict), alert_dict, wrapped
