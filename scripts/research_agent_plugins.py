#!/usr/bin/env python3
"""研发辅助：只发送公开协议和抽象设计，不发送仓库、凭据或运行流量。"""
import concurrent.futures
import json
import os
from pathlib import Path
import urllib.request
import argparse

PROMPTS = {
    "semantic_hooks": "Research advisory for Threshold Agent semantic-security platform. Prior research architecture separates trusted subjects, content origin, candidate actions, sanitization and authorization; no formal proof implementation. We now need out-of-process gRPC plugins with ordered multi-plugin Analyze, Transform, Validate hook chains. Gateway owns authenticated device/App identity, immutable message unit IDs and final reparsing/authorization; plugins may modify only semantic content/tool-argument string units. Config selects implementations and per-request immutable algorithm configuration. Propose default deterministic redaction/risk algorithms and adversarial tests, pipeline finding provenance, original vs sanitized checks, failure/timeout/backpressure and generation isolation. Distinguish heuristic warning from authorization evidence; no claim prompt injection solved. Reply Chinese <=2200 tokens.",
    "architecture": "Review a Go security gateway design. One AgentAdapter reuses HTTP routing, authorization and Sender. Config chooses immutable protocol plugin snapshots (MCP 2025-11-25 tools/call JSON-only scoped subset and A2A v0.3 message/send text-only subset), followed by fixed authenticated device/App binding and additive filters. Existing custom user-agent and agent-agent JSON envelopes retained. Need request-response correlation, strict fields, default-deny unknown actions, no guessing TCP chunk boundaries. Propose minimal protocol+security plugin interface and threat tests, especially dynamic reload/CAS/inflight snapshots, untrusted claims, tool arguments/egress, role injection. Distinguish implementable guarantees from prompt-injection detection. Reply concise Chinese, <=1800 tokens. No invented compatibility claims.",
    "protocol_threats": "Act as adversarial reviewer of MCP 2025-11-25 JSON-RPC tools/call and A2A v0.3 JSON-RPC message/send text-only gateway plugins. Need fail-closed security subset, not full protocol server. Enumerate pitfalls: duplicate JSON keys, id type/large integer/string distinction, result vs error, notifications/batches/SSE, metadata extensions, A2A role/file/data/Task, cross-request response binding, tool annotations not trusted, Unicode URL userinfo/encoded hosts/SSRF and administrator allowlists. Propose conservative bounded action-policy rules and table-driven cases. Explain which restrictions are compatibility subset versus security proof. Reply Chinese <=1800 tokens.",
}


def ask(item):
    name, prompt = item
    base = os.environ["IKUNCODE_BASE_URL"].rstrip("/")
    url = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
    req = urllib.request.Request(url, json.dumps({"model": "gpt-6-astra", "messages": [{"role": "user", "content": prompt}], "max_tokens": 2500}).encode(),
                                 {"Authorization": "Bearer " + os.environ["IKUNCODE_API_KEY"], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as response:
        result = json.load(response)
    out = Path(__file__).resolve().parents[1] / ".cache/agent-plugin-research"
    out.mkdir(parents=True, exist_ok=True)
    (out / (name + ".md")).write_text(result["choices"][0]["message"]["content"])
    return name + ": saved (advisory only)"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--topic", choices=list(PROMPTS))
    args = parser.parse_args()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        selected = {args.topic: PROMPTS[args.topic]} if args.topic else PROMPTS
        for status in executor.map(ask, selected.items()):
            print(status, flush=True)
