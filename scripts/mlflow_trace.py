#!/usr/bin/env python3
"""Export an OpenCode session transcript to MLflow as an OTLP trace.

WHY THIS EXISTS
---------------
OpenCode 1.19.6 already emits OTLP when OTEL_EXPORTER_OTLP_ENDPOINT is
set, and those spans reach MLflow. But they are STRUCTURE ONLY. Measured
on cluster chwvl against a live session: the complete set of span
attributes across 1313 spans was `mlflow.traceRequestId` plus HTTP
metadata on a handful of http.client spans. `LLM.run` itself carries
exactly one attribute -- the trace id.

So the trace tree is there and every input/output panel in the MLflow UI
is empty. There is no prompt, no completion, no model, no token count.

This script fills that gap from the other side: after a session finishes
it reads the transcript back over the OpenCode API and emits a SECOND,
small trace whose spans carry the content as MLflow expects it.

WHY NOT mlflow.autolog()
------------------------
autolog() instruments a Python LLM client. There is no Python LLM client
here -- the model calls happen inside the OpenCode binary (TypeScript,
via @ai-sdk/openai-compatible) talking to LiteLLM. A Python autolog in
this repo would instrument nothing. Nor is `mlflow` installed in the
image (base ghcr.io/anomalyco/opencode, python3 but no pip packages),
and adding it is a heavy dependency for a container whose job is to run
an agent. This module is therefore STDLIB ONLY and speaks OTLP/HTTP JSON
straight to the collector the sandbox is already configured to use.

WHAT MLflow NEEDS, verified by experiment rather than from docs
---------------------------------------------------------------
Posting a span through the collector with these attributes and reading
it back out of MLflow's database confirmed all of this:

  mlflow.spanInputs   JSON string -> renders as the Inputs panel
  mlflow.spanOutputs  JSON string -> renders as the Outputs panel
  mlflow.spanType     "LLM" | "TOOL" | "AGENT" | "CHAT_MODEL"
  gen_ai.request.model -> MLflow DERIVES mlflow.llm.model from this
                          on ingest, so the model shows in the UI
                          without setting the mlflow.* key yourself.

A ROOT SPAN IS EMITTED DELIBERATELY. OpenCode's own spans all reference
a parent that is never exported, so every trace arrives rootless and
both MLflow and Tempo display a trace id instead of a name
("<root span not yet received>"). The session span below has no parent,
so this trace is the one that is actually identifiable in the list.

SPAN NAMES ARE NOT FREE. The Lightwell collector filters the MLflow
pipeline through an allow-list of span-name prefixes (see
lightwell-workshop automation/gitops/cluster/lightwell-observability).
Every name emitted here starts with `Session` or `LLM` so it survives
that filter. Renaming a span here means updating `keepSpanPattern`
there, or it silently vanishes.

FAILURE POLICY: never break the agent run. This is observability. Any
error is logged to stderr and the process still exits 0 unless --strict
is passed.
"""

import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

# MLflow truncates very long attribute values in the UI, and a single
# agent prompt can be tens of KB. Cap what we send so one giant system
# prompt cannot push a batch past the collector's limits.
MAX_VALUE_CHARS = 24_000


def log(msg):
    print(f"mlflow-trace: {msg}", file=sys.stderr)


def _clip(text):
    if text is None:
        return ""
    text = str(text)
    if len(text) <= MAX_VALUE_CHARS:
        return text
    return text[:MAX_VALUE_CHARS] + f"\n...[truncated {len(text) - MAX_VALUE_CHARS} chars]"


def http_json(url, token=None, basic=None, timeout=30):
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if basic:
        raw = base64.b64encode(basic.encode()).decode()
        req.add_header("Authorization", f"Basic {raw}")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def fetch_transcript(base, session_id, basic):
    """Read the session back.

    THE UNPREFIXED PATH COMES FIRST, AND THE ORDER IS LOAD-BEARING.
    OpenCode 1.19.6 serves two message APIs that are NOT equivalent:

      /session/{id}/message       -> the real transcript,
                                     [{info: {...}, parts: [...]}, ...]
      /api/session/{id}/message   -> {"data": [], "cursor": {...}}
                                     i.e. a VALID, EMPTY response

    The second is the one the OpenAPI document advertises, which makes
    it the natural first choice -- and it is the wrong one. Because it
    answers 200 with an empty list rather than erroring, a
    try-/api-then-fall-back ordering never falls back: it exports an
    empty trace and reports success. Verified on chwvl against a live
    session that had two messages.

    So: ask the one that has the data, and only fall back to the
    documented shape if the unprefixed route is gone in a later build.
    """
    last = None
    for path in (f"/session/{session_id}/message", f"/api/session/{session_id}/message"):
        try:
            raw = http_json(base + path, basic=basic)
        except Exception as exc:  # noqa: BLE001 - any failure means try the next shape
            last = exc
            continue
        entries = raw.get("data", raw) if isinstance(raw, dict) else raw
        if isinstance(entries, list) and entries:
            return entries
        last = RuntimeError(f"{path} returned no entries")
    if isinstance(last, Exception) and not isinstance(last, RuntimeError):
        raise RuntimeError(f"could not read transcript: {last}")
    return []


def attr(key, value):
    return {"key": key, "value": {"stringValue": _clip(value)}}


def iattr(key, value):
    return {"key": key, "value": {"intValue": int(value)}}


def ms_to_ns(value, fallback):
    try:
        return int(float(value) * 1_000_000)
    except (TypeError, ValueError):
        return fallback


def build_spans(entries, session_id, agent, run_id, mode):
    """Turn the transcript into a small, readable span tree.

    One root `Session.agent` span, then one child per meaningful turn.
    Tool noise is summarised rather than reproduced: OpenCode already
    emits a span per tool internally, and duplicating them here would
    recreate exactly the flood this is meant to cure.
    """
    now = time.time_ns()
    trace_id = os.urandom(16).hex()
    root_id = os.urandom(8).hex()

    spans = []
    children = []
    model = ""
    tokens_in = tokens_out = 0
    cost = 0.0
    first_ts = None
    last_ts = None
    user_texts = []
    final_text = ""
    tool_names = []

    for e in entries:
        if not isinstance(e, dict):
            continue
        # Shape is {info: {...}, parts: [...]} on /session/{id}/message.
        # `info` carries role/modelID/providerID/tokens/cost/time; the
        # visible content is in `parts` with type=="text". The other
        # part types (step-start, step-finish) are bookkeeping and have
        # text == None, so they are skipped by the join below.
        info = e.get("info") if isinstance(e.get("info"), dict) else e
        parts = e.get("parts") if isinstance(e.get("parts"), list) else []
        etype = info.get("role") or info.get("type") or ""
        text = "\n".join(
            p.get("text") for p in parts
            if isinstance(p, dict) and p.get("type") == "text" and p.get("text")
        )
        created = (info.get("time") or {}).get("created")
        completed = (info.get("time") or {}).get("completed")
        start_ns = ms_to_ns(created, now)
        end_ns = ms_to_ns(completed, start_ns + 1_000_000)
        if first_ts is None or start_ns < first_ts:
            first_ts = start_ns
        if last_ts is None or end_ns > last_ts:
            last_ts = end_ns

        if etype in ("user",):
            user_texts.append(text)
            children.append({
                "traceId": trace_id, "spanId": os.urandom(8).hex(), "parentSpanId": root_id,
                "name": "Session.prompt", "kind": 1,
                "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
                "attributes": [
                    attr("mlflow.spanType", "CHAT_MODEL"),
                    attr("mlflow.spanInputs", json.dumps({"prompt": _clip(text)})),
                    attr("mlflow.spanOutputs", json.dumps({})),
                ],
                "status": {"code": 1},
            })

        elif etype in ("assistant", "assistant-text"):
            if text:
                final_text = text
            model = info.get("modelID") or model
            provider = info.get("providerID") or ""
            tk = info.get("tokens") or {}
            tokens_in += int(tk.get("input") or 0)
            tokens_out += int(tk.get("output") or 0)
            try:
                cost += float(info.get("cost") or 0)
            except (TypeError, ValueError):
                pass
            a = [
                attr("mlflow.spanType", "LLM"),
                attr("mlflow.spanInputs", json.dumps({"messages": [_clip(t) for t in user_texts[-1:]]})),
                attr("mlflow.spanOutputs", json.dumps({"content": _clip(text)})),
            ]
            # MLflow derives mlflow.llm.model from this on ingest.
            if model:
                a.append(attr("gen_ai.request.model", model))
            if provider:
                a.append(attr("gen_ai.system", provider))
            if tk.get("input"):
                a.append(iattr("gen_ai.usage.input_tokens", tk["input"]))
            if tk.get("output"):
                a.append(iattr("gen_ai.usage.output_tokens", tk["output"]))
            children.append({
                "traceId": trace_id, "spanId": os.urandom(8).hex(), "parentSpanId": root_id,
                "name": "LLM.completion", "kind": 1,
                "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
                "attributes": a, "status": {"code": 1},
            })

        elif etype in ("assistant-tool", "tool-state-completed", "tool-state-error"):
            tool = info.get("tool") or (info.get("state") or {}).get("title") or "tool"
            tool_names.append(tool)
            state = info.get("state") or {}
            children.append({
                "traceId": trace_id, "spanId": os.urandom(8).hex(), "parentSpanId": root_id,
                "name": "Session.tool", "kind": 1,
                "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
                "attributes": [
                    attr("mlflow.spanType", "TOOL"),
                    attr("tool.name", tool),
                    attr("mlflow.spanInputs", json.dumps({"input": _clip(state.get("input"))})),
                    attr("mlflow.spanOutputs", json.dumps({"output": _clip(state.get("output"))})),
                ],
                "status": {"code": 2 if etype == "tool-state-error" else 1},
            })

    start_ns = first_ts or now
    end_ns = last_ts or (now + 1_000_000)

    root_attrs = [
        attr("mlflow.spanType", "AGENT"),
        attr("mlflow.spanInputs", json.dumps({"prompt": _clip(user_texts[0] if user_texts else "")})),
        attr("mlflow.spanOutputs", json.dumps({"response": _clip(final_text)})),
        attr("opencode.session_id", session_id),
        attr("opencode.agent", agent),
    ]
    if mode:
        root_attrs.append(attr("lightwell.mode", mode))
    if run_id:
        root_attrs.append(attr("lightwell.run", run_id))
    if model:
        root_attrs.append(attr("gen_ai.request.model", model))
    if tokens_in:
        root_attrs.append(iattr("gen_ai.usage.input_tokens", tokens_in))
    if tokens_out:
        root_attrs.append(iattr("gen_ai.usage.output_tokens", tokens_out))
    if cost:
        root_attrs.append(attr("opencode.cost_usd", f"{cost:.6f}"))
    if tool_names:
        root_attrs.append(attr("opencode.tools_used", ",".join(dict.fromkeys(tool_names))))

    # No parentSpanId -- this is the root the UI names the trace after.
    spans.append({
        "traceId": trace_id, "spanId": root_id,
        "name": f"Session.agent.{agent}" if agent else "Session.agent",
        "kind": 1,
        "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
        "attributes": root_attrs, "status": {"code": 1},
    })
    spans.extend(children)
    return trace_id, spans


def post_otlp(endpoint, payload, timeout=30):
    url = endpoint.rstrip("/")
    if not url.endswith("/v1/traces"):
        url += "/v1/traces"
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    ctx = ssl.create_default_context()
    if url.startswith("https://") and os.environ.get("OTEL_EXPORTER_OTLP_INSECURE_SKIP_VERIFY"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.urlopen(req, timeout=timeout) if url.startswith("http://") \
        else urllib.request.urlopen(req, timeout=timeout, context=ctx)
    with opener as r:
        return r.status


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--session-id", required=True)
    ap.add_argument("--base", default=os.environ.get("OPENCODE_BASE_URL", "http://127.0.0.1:4096"))
    ap.add_argument("--agent", default=os.environ.get("AGENT_NAME", "adapt-plan"))
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID", ""))
    ap.add_argument("--mode", default=os.environ.get("ADAPT_PLAN_MODE", ""))
    ap.add_argument("--endpoint", default=os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", ""))
    ap.add_argument("--strict", action="store_true",
                    help="exit non-zero on failure (default: never fail the agent run)")
    args = ap.parse_args()

    try:
        if not args.endpoint:
            log("OTEL_EXPORTER_OTLP_ENDPOINT is unset; nothing to export")
            return 0

        user = os.environ.get("OPENCODE_SERVER_USERNAME")
        pwd = os.environ.get("OPENCODE_SERVER_PASSWORD")
        basic = f"{user}:{pwd}" if user and pwd else None

        entries = fetch_transcript(args.base, args.session_id, basic)
        if not entries:
            log("transcript is empty; nothing to export")
            return 0

        trace_id, spans = build_spans(entries, args.session_id, args.agent, args.run_id, args.mode)
        payload = {"resourceSpans": [{
            "resource": {"attributes": [
                attr("service.name", "opencode"),
                attr("lightwell.component", "agent-transcript"),
            ] + ([attr("lightwell.guid", os.environ["LIGHTWELL_GUID"])]
                 if os.environ.get("LIGHTWELL_GUID") else [])},
            "scopeSpans": [{"scope": {"name": "lightwell.mlflow_trace"}, "spans": spans}],
        }]}

        status = post_otlp(args.endpoint, payload)
        log(f"exported {len(spans)} spans (trace {trace_id}) -> HTTP {status}")
        return 0
    except Exception as exc:  # noqa: BLE001 - observability must never break the run
        log(f"export failed: {exc}")
        return 1 if args.strict else 0


if __name__ == "__main__":
    sys.exit(main())
