"""Convert OpenTelemetry / structured execution span traces into SHA-256-sealed InputTapes."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from .grid_runtime import NodeGrid, load_default_grid
from .tape import InputTape, build_tape, compute_state_digest


class TraceImportError(ValueError):
    """Raised when an execution span trace payload cannot be normalized into a replay tape."""


@dataclass(order=True, frozen=True)
class _SortableSpan:
    start_ts: int
    span_id: str
    name: str
    original_index: int
    payload: Mapping[str, Any] = field(compare=False)


def _unwrap_otlp_any_value(raw_val: Any) -> Any:
    if not isinstance(raw_val, Mapping):
        return copy.deepcopy(raw_val)
    if "stringValue" in raw_val:
        return str(raw_val["stringValue"])
    if "boolValue" in raw_val:
        return bool(raw_val["boolValue"])
    if "intValue" in raw_val:
        val = raw_val["intValue"]
        return int(val) if isinstance(val, (int, str)) else val
    if "doubleValue" in raw_val:
        return float(raw_val["doubleValue"])
    if "arrayValue" in raw_val and isinstance(raw_val["arrayValue"], Mapping):
        vals = raw_val["arrayValue"].get("values", [])
        if isinstance(vals, list):
            return [_unwrap_otlp_any_value(item) for item in vals]
    if "kvlistValue" in raw_val and isinstance(raw_val["kvlistValue"], Mapping):
        vals = raw_val["kvlistValue"].get("values", [])
        if isinstance(vals, list):
            out: Dict[str, Any] = {}
            for entry in vals:
                if isinstance(entry, Mapping) and "key" in entry:
                    out[str(entry["key"])] = _unwrap_otlp_any_value(entry.get("value"))
            return out
    return copy.deepcopy(dict(raw_val))


def _normalize_span_attributes(raw_attrs: Any) -> Dict[str, Any]:
    if raw_attrs is None:
        return {}
    if isinstance(raw_attrs, Mapping):
        return {str(k): copy.deepcopy(raw_attrs[k]) for k in sorted(raw_attrs.keys())}
    if isinstance(raw_attrs, list):
        collected: Dict[str, Any] = {}
        for item in raw_attrs:
            if isinstance(item, Mapping) and "key" in item:
                collected[str(item["key"])] = _unwrap_otlp_any_value(item.get("value"))
        return {k: collected[k] for k in sorted(collected.keys())}
    raise TraceImportError("Span attributes must be an object or OTLP key-value array")


def _extract_raw_spans(trace_payload: Any) -> List[Mapping[str, Any]]:
    if isinstance(trace_payload, list):
        spans = trace_payload
    elif isinstance(trace_payload, Mapping):
        if "spans" in trace_payload and isinstance(trace_payload["spans"], list):
            spans = trace_payload["spans"]
        elif "resourceSpans" in trace_payload and isinstance(trace_payload["resourceSpans"], list):
            spans = []
            for res_span in trace_payload["resourceSpans"]:
                if not isinstance(res_span, Mapping):
                    continue
                scope_list = res_span.get("scopeSpans")
                if not isinstance(scope_list, list):
                    scope_list = res_span.get("instrumentationLibrarySpans", [])
                if not isinstance(scope_list, list):
                    continue
                for scope_item in scope_list:
                    if isinstance(scope_item, Mapping) and isinstance(scope_item.get("spans"), list):
                        spans.extend(scope_item["spans"])
        else:
            raise TraceImportError("Trace object must contain 'spans' or OTLP 'resourceSpans'")
    else:
        raise TraceImportError("Trace payload must be a span array or OTLP JSON object")

    out: List[Mapping[str, Any]] = []
    for item in spans:
        if not isinstance(item, Mapping):
            raise TraceImportError("Every span entry must be a JSON object")
        out.append(item)
    return out


def _parse_start_timestamp(span: Mapping[str, Any], fallback_index: int) -> int:
    for key in ("startTimeUnixNano", "start_time_unix_nano", "start_time_ns", "timestamp_ns"):
        if key in span and span[key] is not None:
            raw = span[key]
            if isinstance(raw, bool):
                continue
            if isinstance(raw, int):
                return raw
            if isinstance(raw, str) and raw.strip().isdigit():
                return int(raw.strip())
    return fallback_index


def spans_to_tape(
    trace_payload: Any,
    *,
    seed: Optional[int] = None,
    engine_version: Optional[str] = None,
    tick_rate_hz: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
) -> InputTape:
    """Convert an OpenTelemetry / OTLP or flat span list into a validated SHA-256-sealed InputTape."""
    active_grid = grid if grid is not None else load_default_grid()
    raw_spans = _extract_raw_spans(trace_payload)
    max_spans = active_grid.get_int("max_imported_spans")
    if len(raw_spans) > max_spans:
        raise TraceImportError(f"Span count {len(raw_spans)} exceeds max_imported_spans {max_spans}")

    indexed_spans: List[_SortableSpan] = []
    for idx, sp in enumerate(raw_spans):
        start_ts = _parse_start_timestamp(sp, idx)
        span_id = str(sp.get("spanId", sp.get("span_id", "")))
        name = str(sp.get("name", "unnamed_span"))
        indexed_spans.append(_SortableSpan(start_ts, span_id, name, idx, sp))

    indexed_spans.sort()

    frames: List[Dict[str, Any]] = []
    trace_ids: List[str] = []
    for tick, item in enumerate(indexed_spans):
        span_id = item.span_id
        name = item.name
        sp = item.payload
        attrs = _normalize_span_attributes(sp.get("attributes"))
        trace_id = str(sp.get("traceId", sp.get("trace_id", "")))
        if trace_id and trace_id not in trace_ids:
            trace_ids.append(trace_id)

        parent_id = str(sp.get("parentSpanId", sp.get("parent_span_id", "")))
        kind_val = sp.get("kind", "INTERNAL")
        status_obj = sp.get("status")
        if isinstance(status_obj, Mapping):
            status_code = str(status_obj.get("code", "UNSET"))
        else:
            status_code = str(sp.get("status_code", "UNSET"))

        input_attrs: Dict[str, Any] = {}
        snapshot_attrs: Dict[str, Any] = {}
        for attr_key, attr_val in attrs.items():
            if attr_key.startswith(("snapshot.", "state.", "output.", "gen_ai.response.")):
                snapshot_attrs[attr_key] = attr_val
            else:
                input_attrs[attr_key] = attr_val

        frame_input: Dict[str, Any] = {
            "span_name": name,
            "span_kind": str(kind_val),
            "status_code": status_code,
            "attributes": input_attrs,
        }
        if span_id:
            frame_input["span_id"] = span_id
        if parent_id:
            frame_input["parent_span_id"] = parent_id

        snapshot_payload: Dict[str, Any] = {
            "span_name": name,
            "status_code": status_code,
            "outputs": snapshot_attrs,
        }
        digest = compute_state_digest(snapshot_payload, tick=tick, grid=active_grid)
        frames.append(
            {
                "tick": tick,
                "input": frame_input,
                "snapshot": snapshot_payload,
                "digest": digest,
            }
        )

    effective_seed = active_grid.get_int("default_imported_seed") if seed is None else seed
    effective_engine = (
        active_grid.get_str("default_imported_engine_version")
        if engine_version is None
        else engine_version
    )
    meta: Dict[str, Any] = {
        "source_format": "opentelemetry_spans",
        "imported_span_count": len(frames),
    }
    if trace_ids:
        meta["trace_ids"] = sorted(trace_ids)

    sealed_dict = build_tape(
        seed=effective_seed,
        engine_version=effective_engine,
        frames=frames,
        tick_rate_hz=tick_rate_hz,
        metadata=meta,
        grid=active_grid,
    )
    return InputTape.from_dict(sealed_dict, grid=active_grid)
