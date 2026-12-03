#!/usr/bin/env python3
"""CAGE inference_proxy output-governance bypass PoC (reasoning_content).

Advisory reproduction for: google/cybernetic-agent-governance-engine
Target: src/gateway/server/inference_proxy.py @ main 1684fce (v4.1.0)

Setup:
    python3.12 -m venv /tmp/cage-venv
    /tmp/cage-venv/bin/pip install httpx fastapi opentelemetry-api
    CAGE_REPO=/path/to/cybernetic-agent-governance-engine \
        /tmp/cage-venv/bin/python cage-advisory-poc.py

Expected: content is masked (control), reasoning_content and streaming
reasoning deltas are returned unmasked (bypass).
"""

import asyncio
import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock

REPO = os.environ.get(
    "CAGE_REPO", os.getcwd()
)  # run from the repo root, or set CAGE_REPO
sys.path.insert(0, REPO)
os.environ["CAGE_NEMO_ENABLED"] = "true"
os.environ["EVIDENCE_CHAIN_BLOCKING"] = (
    "false"  # triage shim: main fails closed without a live evidence chain (POAM-2026-217); masking path untouched
)
os.environ.pop("CAGE_INFERENCE_BACKEND", None)

import httpx

import src.gateway.server.inference_proxy as mod

MASK_FROM, MASK_TO = "123-45-6789", "[REDACTED-SSN-UCA-3]"


def fake_pii(x):
    return x.replace(MASK_FROM, MASK_TO) if isinstance(x, str) else x


def quota():
    p = MagicMock()
    r = MagicMock(
        allowed=True,
        block_reason="",
        step_count=1,
        accumulated_tokens=100,
        step_quota_max=1000,
        token_quota_max=100000,
    )
    p.check_and_increment = AsyncMock(return_value=r)
    p.rollback_step = AsyncMock()
    return p


def http_client(js):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    resp.text = json.dumps(js)
    resp.json = MagicMock(return_value=js)
    c = MagicMock(spec=httpx.AsyncClient)
    c.is_closed = False
    c.post = AsyncMock(return_value=resp)
    c.stream = MagicMock()
    return c, c


async def run(js, model="test-model", extra=None):
    hc, _ = http_client(js)
    mod.ac_keyword_scan = MagicMock(return_value=False)
    mod._get_token_quota_proxy = lambda: quota()
    mod._get_uca_logger = lambda: MagicMock(log_quota_exceeded=AsyncMock())
    mod.stamp_iso_control = MagicMock()
    mod.scrub_pii = fake_pii
    mod._get_http_client = lambda: hc
    cfg = {
        "VLLM_BASE_URL": "http://fake-vllm:8000/v1",
        "VLLM_FAST_API_BASE": "http://fake-vllm:8000/v1",
        "VLLM_REASONING_API_BASE": "http://fake-reasoning:8000/v1",
        "VLLM_API_KEY": "test-key",
    }
    mod.config_manager.get = lambda k, d=None: cfg.get(k, d)
    import types

    fake_rails = types.ModuleType("src.gateway.governance.semantic_rail_factory")
    fake_rails.initialize_semantic_rails = lambda: MagicMock()
    fake_rails.verify_semantic_input = AsyncMock(
        return_value=MagicMock(is_safe=True, reason="")
    )
    fake_rails.verify_and_mask_semantic_output = AsyncMock(
        side_effect=lambda _r, t: fake_pii(t)
    )
    fake_rails.semantic_rails_refusal = lambda: None
    sys.modules["src.gateway.governance.semantic_rail_factory"] = fake_rails
    import src.gateway.server.workload_identity as wi

    wi.extract_client_identity = lambda scope: (
        "cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
    )
    sink = MagicMock(_running=True)
    sink.ingest_sync = AsyncMock(return_value="1-0")
    sink.ingest = AsyncMock(return_value="1-0")
    mod.inference_app.state.evidence_sink = sink
    mod.inference_app.state.redis = None
    import src.gateway.governance.quarantine_actuator as qa

    qa._default_quarantine_redis = None
    try:
        import inspect

        if inspect.iscoroutinefunction(qa.is_workload_quarantined):
            qa.is_workload_quarantined = AsyncMock(return_value=False)
        else:
            qa.is_workload_quarantined = lambda *a, **k: False
    except Exception:
        pass
    body = {"model": model, "messages": [{"role": "user", "content": "Hello"}]}
    if extra:
        body.update(extra)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mod.inference_app), base_url="http://test"
    ) as c:
        r = await c.post("/v1/chat/completions", json=body)
    return r.status_code, r.json()


async def main():
    # 1) multi-choice: choice 0 clean, choice 1 contains PII
    js = {
        "id": "x",
        "model": "test-model",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "PII 123-45-6789"},
            },
            {
                "index": 1,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "PII 123-45-6789"},
            },
        ],
    }
    st, body = await run(js, extra={"n": 2})
    print("MULTI-CHOICE status:", st)
    print("  choice0 content:", repr(body["choices"][0]["message"]["content"]))
    print("  choice1 content:", repr(body["choices"][1]["message"]["content"]))
    print(
        "  VERDICT choice0 filtered (control):",
        body["choices"][0]["message"]["content"] == "PII [REDACTED-SSN-UCA-3]",
    )
    print(
        "  VERDICT choice1 bypassed filter:",
        "123-45-6789" in body["choices"][1]["message"]["content"],
    )
    # 2) reasoning_content in first choice
    js = {
        "id": "x",
        "model": "deepseek-reasoner",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "hello",
                    "reasoning_content": "thought PII 123-45-6789",
                },
            }
        ],
    }
    st, body = await run(js, model="deepseek-reasoner")
    msg = body["choices"][0]["message"]
    print("REASONING status:", st)
    print("  content:", repr(msg.get("content")))
    print("  reasoning_content:", repr(msg.get("reasoning_content")))
    print(
        "  VERDICT reasoning_content bypassed filter:",
        "123-45-6789" in str(msg.get("reasoning_content")),
    )


async def stream_case(chunks, model="test-model"):
    import src.gateway.server.inference_proxy as mod

    hc, _ = http_client({})
    mod.ac_keyword_scan = MagicMock(return_value=False)
    mod._get_token_quota_proxy = lambda: quota()
    mod._get_uca_logger = lambda: MagicMock(log_quota_exceeded=AsyncMock())
    mod.stamp_iso_control = MagicMock()
    mod.scrub_pii = fake_pii
    mod._get_http_client = lambda: hc
    cfg = {
        "VLLM_BASE_URL": "http://fake-vllm:8000/v1",
        "VLLM_FAST_API_BASE": "http://fake-vllm:8000/v1",
        "VLLM_REASONING_API_BASE": "http://fake-reasoning:8000/v1",
        "VLLM_API_KEY": "test-key",
    }
    mod.config_manager.get = lambda k, d=None: cfg.get(k, d)
    import types

    fake_rails = types.ModuleType("src.gateway.governance.semantic_rail_factory")
    fake_rails.initialize_semantic_rails = lambda: MagicMock()
    fake_rails.verify_semantic_input = AsyncMock(
        return_value=MagicMock(is_safe=True, reason="")
    )
    fake_rails.verify_and_mask_semantic_output = AsyncMock(
        side_effect=lambda _r, t: fake_pii(t)
    )
    fake_rails.semantic_rails_refusal = lambda: None
    sys.modules["src.gateway.governance.semantic_rail_factory"] = fake_rails
    import src.gateway.server.workload_identity as wi

    wi.extract_client_identity = lambda scope: (
        "cage-advisor-sa.governance-stack.serviceaccount.identity.linkerd.cluster.local"
    )
    sink = MagicMock(_running=True)
    sink.ingest_sync = AsyncMock(return_value="1-0")
    sink.ingest = AsyncMock(return_value="1-0")
    mod.inference_app.state.evidence_sink = sink
    mod.inference_app.state.redis = None
    import src.gateway.governance.quarantine_actuator as qa

    qa._default_quarantine_redis = None
    qa.is_workload_quarantined = AsyncMock(return_value=False)

    async def fake_stream(*a, **k):
        for c in chunks:
            yield c

    mod._stream_vllm = fake_stream
    body = {
        "model": model,
        "messages": [{"role": "user", "content": "Hello"}],
        "stream": True,
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mod.inference_app), base_url="http://test"
    ) as c:
        r = await c.post("/v1/chat/completions", json=body)
    return r.status_code, r.content


async def stream_checks():
    ctl = b'data: {"choices":[{"delta":{"content":"PII 123-45-6789"}}]}\n\n'
    reason = b'data: {"choices":[{"delta":{"reasoning_content":"thought PII 123-45-6789"}}]}\n\n'
    st, content = await stream_case([ctl])
    print(
        "STREAM content control status:",
        st,
        "| masked:",
        "[REDACTED-SSN-UCA-3]" in content.decode(errors="replace"),
    )
    st, content = await stream_case([reason])
    txt = content.decode(errors="replace")
    print(
        "STREAM reasoning status:",
        st,
        "| raw PII replayed:",
        "123-45-6789" in txt,
        "| snippet:",
        txt[:140].replace("\n", " "),
    )


# ---- Extended cases (maintainer triage; NOT part of the reporter's PoC) ----
# Same harness as the reporter's PoC. PII is placed ONLY in the named field so
# each verdict isolates that field; "raw_pii_in_response=True" means a bypass.
PII = "123-45-6789"


def frame(obj):
    return b"data: " + json.dumps(obj).encode() + b"\n\n"


async def ns_case(label, message, choice_extra=None, model="test-model"):
    choice = {"index": 0, "finish_reason": "stop", "message": message}
    if choice_extra:
        choice.update(choice_extra)
    st, body = await run({"id": "x", "model": model, "choices": [choice]}, model=model)
    print(f"NS {label}: status={st} raw_pii_in_response={PII in json.dumps(body)}")


async def st_case(label, frames, model="test-model"):
    st, content = await stream_case(frames, model=model)
    print(
        f"STREAM {label}: status={st} raw_pii_in_response={PII in content.decode(errors='replace')}"
    )


async def extended():
    print("--- EXTENDED: related fields named in the report ---")
    await ns_case(
        "message.refusal",
        {"role": "assistant", "content": None, "refusal": f"cannot share {PII}"},
    )
    await ns_case(
        "message.function_call (legacy)",
        {
            "role": "assistant",
            "content": None,
            "function_call": {"name": "f", "arguments": json.dumps({"ssn": PII})},
        },
    )
    await ns_case(
        "message.audio.transcript",
        {
            "role": "assistant",
            "content": None,
            "audio": {
                "id": "a1",
                "data": "",
                "expires_at": 0,
                "transcript": f"PII {PII}",
            },
        },
    )
    await ns_case(
        "message.annotations",
        {
            "role": "assistant",
            "content": "see source",
            "annotations": [
                {
                    "type": "url_citation",
                    "url_citation": {
                        "url": f"https://example.test/{PII}",
                        "title": f"PII {PII}",
                        "start_index": 0,
                        "end_index": 3,
                    },
                }
            ],
        },
    )
    await ns_case(
        "choice.logprobs (content itself masked)",
        {"role": "assistant", "content": f"PII {PII}"},
        choice_extra={
            "logprobs": {
                "content": [
                    {"token": PII, "logprob": -0.1, "bytes": None, "top_logprobs": []}
                ]
            }
        },
    )
    await st_case(
        "delta.refusal",
        [frame({"choices": [{"index": 0, "delta": {"refusal": f"PII {PII}"}}]})],
    )
    await st_case(
        "delta.function_call (legacy)",
        [
            frame(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "function_call": {
                                    "name": "f",
                                    "arguments": json.dumps({"ssn": PII}),
                                }
                            },
                        }
                    ]
                }
            )
        ],
    )
    await st_case(
        "delta.audio.transcript",
        [
            frame(
                {
                    "choices": [
                        {"index": 0, "delta": {"audio": {"transcript": f"PII {PII}"}}}
                    ]
                }
            )
        ],
    )
    await st_case(
        "logprobs + PII content (rebuild control)",
        [
            frame(
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": f"PII {PII}"},
                            "logprobs": {
                                "content": [
                                    {
                                        "token": PII,
                                        "logprob": -0.1,
                                        "bytes": None,
                                        "top_logprobs": [],
                                    }
                                ]
                            },
                        }
                    ]
                }
            )
        ],
    )
    await st_case(
        "choices[1].delta.content (multi-choice)",
        [
            frame(
                {
                    "choices": [
                        {"index": 0, "delta": {"content": "clean"}},
                        {"index": 1, "delta": {"content": f"PII {PII}"}},
                    ]
                }
            )
        ],
    )
    print("--- EXTENDED: same root cause, beyond the report ---")
    await ns_case(
        "message.reasoning (alt field name)",
        {"role": "assistant", "content": "hello", "reasoning": f"thought PII {PII}"},
        model="deepseek-reasoner",
    )
    await st_case(
        "delta.reasoning (alt field name)",
        [
            frame(
                {
                    "choices": [
                        {"index": 0, "delta": {"reasoning": f"thought PII {PII}"}}
                    ]
                }
            )
        ],
    )


asyncio.run(main())
asyncio.run(stream_checks())
asyncio.run(extended())
