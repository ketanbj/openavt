"""Measure optional mapping/signature cost, independently of audio transport."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import time
from pathlib import Path

from modality_trust import composition, crypto

from openavt.gateway import Request
from openavt.handoff import SEMANTICS, VoiceContext


def run(runs: int):
    if type(runs) is not int or not 1 <= runs <= 10000:
        raise ValueError("runs must be between 1 and 10000")
    signer = crypto.Signer.generate("synthetic-voice-server")
    source = Request("synthetic-request", "order.read", "order-1", "alice", {"item": 1}, "n", "not-exported")

    def mapped(**changes):
        values = dict(
            request=source,
            peer=b"synthetic-verified-peer",
            call_id="synthetic-call",
            principal="alice",
            audience="target.example",
            purpose="read-order",
        )
        values.update(changes)
        return VoiceContext(**values)

    context = mapped()
    body = dict(
        challenge=dict(
            v=2,
            modality="voice",
            audience="target.example",
            interaction_id="synthetic-interaction",
            nonce="synthetic-nonce",
            request_digest=context.action_digest,
            context_digest=context.digest,
            profile_digest="a" * 64,
            issued_at=100,
            expires_at=130,
        ),
        context=context.document,
        semantics=SEMANTICS,
    )
    token = composition.sign(signer, "voice-handoff", body)
    samples = {}
    for name, operation in (
        ("mapping", mapped),
        ("signature", lambda: composition.sign(signer, "voice-handoff", body)),
        (
            "signature_verification",
            lambda: composition.verify(token, {signer.issuer: signer.public_key}, "voice-handoff"),
        ),
    ):
        durations = []
        for _ in range(runs):
            started = time.perf_counter_ns()
            operation()
            durations.append(time.perf_counter_ns() - started)
        samples[name] = dict(
            median_ns=statistics.median(durations), min_ns=min(durations), max_ns=max(durations)
        )
    controls = []
    for name, changed in (
        ("purpose", mapped(purpose="different-purpose")),
        ("principal", mapped(principal="bob")),
        ("audience", mapped(audience="different.example")),
        (
            "arguments",
            mapped(
                request=Request(
                    source.id,
                    source.action,
                    source.resource,
                    source.customer,
                    {"item": 2},
                    "n",
                    "not-exported",
                )
            ),
        ),
    ):
        controls.append(
            dict(
                mutation=name,
                naive_request_id_accepts=changed.document["request_id"] == source.id,
                exact_context_accepts=changed.digest == context.digest,
            )
        )
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return dict(
        schema="openavt-handoff-overhead/1",
        revision=revision,
        source_sha256={
            str(path.relative_to(Path(__file__).resolve().parents[1])): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in (
                Path(__file__).resolve(),
                Path(__file__).resolve().parents[1] / "src/openavt/handoff.py",
            )
        },
        python=platform.python_version(),
        platform=platform.platform(),
        runs=runs,
        timings=samples,
        controls=controls,
        scope="synthetic local mapping and signing only; transport latency and external effects excluded",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output must be a fresh path")
    report = run(args.runs)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"Wrote {args.runs} mapping/signature samples to {args.output}")
