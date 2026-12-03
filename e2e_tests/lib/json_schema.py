"""Strict JSON schema validators for HostStat, SysInfo(11), IpInfo(13), DiskInfo(6), and stat_server APIs."""

from __future__ import annotations

import json
import math
from typing import Any, Mapping

U32_MAX = 0xFFFFFFFF
TUPD_UNDERFLOW_SENTINELS = (4294967294, 4294967295)


class JSONSchemaError(AssertionError):
    """Raised when a JSON report or server API response violates strict schema contracts."""


def _is_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_nonneg_int(val: Any) -> bool:
    return _is_int(val) and val >= 0


def _is_u32(val: Any) -> bool:
    return _is_int(val) and 0 <= val <= U32_MAX


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _is_str(val: Any) -> bool:
    return isinstance(val, str)


# 11 required fields on SysInfo (note exact spelling: "cpu_vender_id")
SYS_INFO_SPEC: dict[str, str] = {
    "name": "str",
    "version": "str",
    "os_name": "str",
    "os_arch": "str",
    "os_family": "str",
    "os_release": "str",
    "kernel_version": "str",
    "cpu_num": "u32",
    "cpu_brand": "str",
    "cpu_vender_id": "str",
    "host_name": "str",
}

# 13 required fields on IpInfo
IP_INFO_SPEC: dict[str, str] = {
    "query": "str",
    "source": "str",
    "continent": "str",
    "country": "str",
    "region_name": "str",
    "city": "str",
    "isp": "str",
    "org": "str",
    "as": "str",
    "asname": "str",
    "lat": "num",
    "lon": "num",
    "timezone": "str",
}

# 6 required fields on DiskInfo
DISK_INFO_SPEC: dict[str, str] = {
    "name": "str",
    "mount_point": "str",
    "file_system": "str",
    "total": "u64",
    "used": "u64",
    "free": "u64",
}

# 26 mandatory fields required by upstream Rust HostStat deserialization
HOST_STAT_MANDATORY_SPEC: dict[str, str] = {
    "name": "str",
    "uptime": "u64",
    "load_1": "num",
    "load_5": "num",
    "load_15": "num",
    "ping_10010": "num",
    "ping_189": "num",
    "ping_10086": "num",
    "time_10010": "num",
    "time_189": "num",
    "time_10086": "num",
    "tcp": "u32",
    "udp": "u32",
    "process": "u32",
    "thread": "u32",
    "network_rx": "u64",
    "network_tx": "u64",
    "network_in": "u64",
    "network_out": "u64",
    "cpu": "num",
    "memory_total": "u64",
    "memory_used": "u64",
    "swap_total": "u64",
    "swap_used": "u64",
    "hdd_total": "u64",
    "hdd_used": "u64",
}

# Additional top-level fields required by PROJECT.md Interface Contract #3 (strict all-fields JSON)
HOST_STAT_EXPLICIT_EXTRA_SPEC: dict[str, str] = {
    "alias": "str",
    "type": "str",
    "location": "str",
    "notify": "bool",
    "vnstat": "bool",
    "online4": "bool",
    "online6": "bool",
    "last_network_in": "u64",
    "last_network_out": "u64",
    "gid": "str",
    "weight": "u64",
    "si": "bool",
    "version": "str",
    "frame": "str",
    "latest_ts": "u64",
}


def _check_type(ctx: str, key: str, val: Any, kind: str) -> None:
    if kind == "str":
        if not _is_str(val):
            raise JSONSchemaError(f"{ctx}.{key}: expected str, got {type(val).__name__} ({val!r})")
    elif kind == "bool":
        if not _is_bool(val):
            raise JSONSchemaError(f"{ctx}.{key}: expected bool, got {type(val).__name__} ({val!r})")
    elif kind == "u32":
        if not _is_u32(val):
            raise JSONSchemaError(f"{ctx}.{key}: expected u32 int, got {type(val).__name__} ({val!r})")
    elif kind == "u64":
        if not _is_nonneg_int(val):
            raise JSONSchemaError(f"{ctx}.{key}: expected non-neg int, got {type(val).__name__} ({val!r})")
    elif kind == "num":
        if not _is_num(val):
            raise JSONSchemaError(f"{ctx}.{key}: expected finite number, got {type(val).__name__} ({val!r})")
    else:
        raise ValueError(f"Unknown kind {kind!r}")


def _validate_spec_dict(obj: Any, spec: Mapping[str, str], ctx: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise JSONSchemaError(f"{ctx}: expected JSON object (dict), got {type(obj).__name__}")
    missing = [k for k in spec if k not in obj]
    if missing:
        raise JSONSchemaError(f"{ctx}: missing required field(s): {missing}")
    for key, kind in spec.items():
        _check_type(ctx, key, obj[key], kind)
    return obj


def validate_sys_info_json(obj: Any) -> dict[str, Any]:
    """Validate strict 11-field SysInfo JSON (explicitly rejecting 'cpu_vendor_id' typo)."""
    if not isinstance(obj, dict):
        raise JSONSchemaError(f"sys_info: expected JSON object, got {type(obj).__name__}")
    if "cpu_vendor_id" in obj:
        raise JSONSchemaError(
            "sys_info: illegal typo key 'cpu_vendor_id' present (upstream schema requires 'cpu_vender_id'!)"
        )
    return _validate_spec_dict(obj, SYS_INFO_SPEC, "sys_info")


def validate_ip_info_json(obj: Any) -> dict[str, Any]:
    """Validate strict 13-field IpInfo JSON (zero omitempty drops)."""
    return _validate_spec_dict(obj, IP_INFO_SPEC, "ip_info")


def validate_disk_info_json(obj: Any, idx: int = 0) -> dict[str, Any]:
    """Validate strict 6-field DiskInfo JSON (zero omitempty drops)."""
    return _validate_spec_dict(obj, DISK_INFO_SPEC, f"disks[{idx}]")


def validate_host_stat_json(
    payload: Any,
    *,
    strict_all_fields: bool = True,
    require_si_false: bool = True,
    check_tupd_underflow: bool = True,
) -> dict[str, Any]:
    """Validate an inbound HTTP POST /report JSON payload against HostStat + Contract #3."""
    if not isinstance(payload, dict):
        raise JSONSchemaError(f"HostStat: expected JSON object, got {type(payload).__name__}")

    _validate_spec_dict(payload, HOST_STAT_MANDATORY_SPEC, "HostStat")
    if strict_all_fields:
        _validate_spec_dict(payload, HOST_STAT_EXPLICIT_EXTRA_SPEC, "HostStat")

    if not payload["name"]:
        raise JSONSchemaError("HostStat.name must be non-empty")

    # disks MUST be a JSON array (never null) when strict_all_fields is True or present
    if strict_all_fields and "disks" not in payload:
        raise JSONSchemaError("HostStat.disks key is missing (must be JSON array [], never omitted/null)")
    if "disks" in payload:
        disks = payload["disks"]
        if not isinstance(disks, list):
            raise JSONSchemaError(
                f"HostStat.disks must be a JSON array (list), got {type(disks).__name__} ({disks!r})"
            )
        for i, d in enumerate(disks):
            validate_disk_info_json(d, idx=i)

    if require_si_false and payload.get("si") is not False:
        raise JSONSchemaError(f"HostStat.si must be False on Linux, got {payload.get('si')!r}")

    if not (0.0 <= float(payload["cpu"]) <= 100.0):
        raise JSONSchemaError(f"HostStat.cpu out of 0..100 range: {payload['cpu']}")
    for pf in ("ping_10010", "ping_189", "ping_10086"):
        if not (0.0 <= float(payload[pf]) <= 100.0):
            raise JSONSchemaError(f"HostStat.{pf} out of 0..100 range: {payload[pf]}")
    for tf in ("time_10010", "time_189", "time_10086"):
        if float(payload[tf]) < 0.0:
            raise JSONSchemaError(f"HostStat.{tf} must be >= 0: {payload[tf]}")

    if check_tupd_underflow:
        for cf in ("tcp", "udp", "process", "thread"):
            if payload[cf] in TUPD_UNDERFLOW_SENTINELS:
                raise JSONSchemaError(
                    f"HostStat.{cf} exhibits BusyBox uint32 underflow sentinel: {payload[cf]}"
                )

    if payload.get("sys_info") is not None:
        validate_sys_info_json(payload["sys_info"])
    if payload.get("ip_info") is not None:
        validate_ip_info_json(payload["ip_info"])

    return payload


def validate_http_json_request(
    headers: Mapping[str, str],
    body: bytes,
    *,
    strict_all_fields: bool = True,
    require_si_false: bool = True,
    check_tupd_underflow: bool = True,
) -> dict[str, Any]:
    """Validate HTTP headers + uncompressed UTF-8 JSON HostStat body."""
    norm = {k.lower(): v for k, v in headers.items()}
    ct = norm.get("content-type", "")
    if not ct.lower().startswith("application/json"):
        raise JSONSchemaError(
            f"Expected Content-Type starting with 'application/json', got {ct!r}"
        )
    ce = norm.get("content-encoding", "").strip().lower()
    if ce and ce != "identity":
        raise JSONSchemaError(
            f"HTTP JSON request MUST be uncompressed; got Content-Encoding: {ce!r}"
        )
    if not body:
        raise JSONSchemaError("Empty HTTP JSON request body")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JSONSchemaError(f"Invalid UTF-8 JSON body: {exc}") from exc

    return validate_host_stat_json(
        parsed,
        strict_all_fields=strict_all_fields,
        require_si_false=require_si_false,
        check_tupd_underflow=check_tupd_underflow,
    )


def validate_server_stats_entry(entry: Any, *, admin: bool = False) -> dict[str, Any]:
    """Validate an entry from real stat_server /json/stats.json or /api/admin/stats.json."""
    if not isinstance(entry, dict):
        raise JSONSchemaError(f"server entry: expected dict, got {type(entry).__name__}")
    required = {
        "name": "str",
        "alias": "str",
        "type": "str",
        "location": "str",
        "uptime": "str",
        "notify": "bool",
        "vnstat": "bool",
        "online4": "bool",
        "online6": "bool",
        "si": "bool",
        "load_1": "num",
        "load_5": "num",
        "load_15": "num",
        "ping_10010": "num",
        "ping_189": "num",
        "ping_10086": "num",
        "time_10010": "num",
        "time_189": "num",
        "time_10086": "num",
        "cpu": "num",
        "tcp_count": "u32",
        "udp_count": "u32",
        "process_count": "u32",
        "thread_count": "u32",
        "network_rx": "u64",
        "network_tx": "u64",
        "network_in": "u64",
        "network_out": "u64",
        "memory_total": "u64",
        "memory_used": "u64",
        "swap_total": "u64",
        "swap_used": "u64",
        "hdd_total": "u64",
        "hdd_used": "u64",
        "weight": "u64",
        "latest_ts": "u64",
    }
    _validate_spec_dict(entry, required, "stat_server.entry")
    for cf in ("tcp_count", "udp_count", "process_count", "thread_count"):
        if entry[cf] in TUPD_UNDERFLOW_SENTINELS:
            raise JSONSchemaError(
                f"stat_server.entry.{cf} has BusyBox underflow sentinel: {entry[cf]}"
            )
    if admin:
        if entry.get("sys_info") is not None:
            validate_sys_info_json(entry["sys_info"])
        if entry.get("ip_info") is not None:
            validate_ip_info_json(entry["ip_info"])
    return entry
