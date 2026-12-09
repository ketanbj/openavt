# Optional context-bound voice handoff

The [voice RFC](rfc-context-bound-handoff.md) is implemented as an optional,
server-side adapter in `openavt.handoff`. A signed assertion means only that an
authenticated protected request matching the recorded context was observed.
It establishes neither speaker intent, physical presence, permission at another
service, nor completion of an external action. A caller that receives
`RequestOutcomeUnknown` must still use explicit application recovery.

## Install and connect

Voice-only SDK behavior is unchanged. The adapter lazily loads a separately
installed, compatible OpenModalityTrust core with the **composition v2** codec.
From the sibling workspace, install the matching implementation revision:

```sh
UV_CACHE_DIR=output/uv-cache uv pip install --python .venv/bin/python -e ../open-modality-trust/core
```

Importing OpenAVT or using its normal gateway does not load that dependency.
Using the adapter without the compatible core produces an explicit dependency
error. The first shared composition predicate remains **sight AND tactile**;
a voice assertion cannot replace either stage or act as a composition grant.

Configure a separate voice assertion signer and pin its public key at the
receiver. The trusted server explicitly supplies these bindings:

| Field | Source and meaning |
| --- | --- |
| Principal | A server mapping from verified policy claims to the downstream principal namespace. Never copy an unverified customer label. |
| Purpose | Explicit server/application configuration; the existing voice request has no purpose field. |
| Audience | The explicit downstream receiver; an authenticated voice service's hostname is not an inferred downstream audience. |
| Action, resource, arguments | Exact snapshot of the parsed, server-authorized protected request. Restricted JSON and canonical digest match shared `Action`. |
| Request ID, customer, peer certificate hash, call ID | Source metadata without a shared `Action` equivalent. Bound in a separate context digest in the same assertion. The voice grant and authorization nonce are excluded. |

A minimal configuration, with application-owned `map_principal` and current
`authorize_downstream` policies, is:

```python
from modality_trust.crypto import Signer
from openavt import Gateway
from openavt.handoff import VoiceContext, VoiceHandoffIssuer, VoiceHandoffReceiver

signer = Signer.generate("voice-observer")  # Separate from owner/modality keys.
target = VoiceHandoffReceiver(
    "handoff.sqlite3",
    profile=target_profile,
    issuers={signer.issuer: signer.public_key},
)

async def fresh_challenge(context):
    return target.challenge(context)

async def emit(assertion, context):
    # A real deployment delivers this to its pinned downstream receiver.
    # This independently checks its exact Action and current grant.
    target.accept(assertion, context, authorize=authorize_downstream)

observer = VoiceHandoffIssuer(
    signer,
    mapper=lambda session, request, claims: VoiceContext(
        request=request,
        peer=session.peer_certificate,
        call_id=session.call_id,
        principal=map_principal(claims),
        audience="target.example",
        purpose="read-order",
    ),
    challenge=fresh_challenge,
    emit=emit,
)
gateway = Gateway(voice_policy, on_verified=observer)
```

`target_profile` is the verifier-selected immutable v2 profile from the shared
core. The receiver derives its audience, exact action digest and profile digest
from that profile, and rejects contexts for a different action even when another
grant would authorize them;
`voice_policy`, `map_principal`, and `authorize_downstream` are trusted application
configuration. They are not model tools. The authorizer returns literal `True`
only after checking the exact action plus the receiving grant's current scope,
expiry, revocation and use state. An absent authorizer fails closed. The receiver's
return value is an observation acceptance, with no effect or transferable grant.

## Verification and state

The optional gateway observer runs after request validation, authorization, risk
assessment and any policy revalidation, before invoking the business handler.
An observer failure prevents the handler and returns a sanitized error. When a
policy supports revalidation, it is checked again after observer IO, immediately
before the handler. A later
handler failure or lost response cannot turn the assertion into proof of success.

The issuer verifies its mapped snapshot against the authenticated request and
binds the receiver's fresh challenge, target action digest, full source-context
digest, profile digest, nonce and bounded validity window. The signed kind is
`voice-handoff` in the separate OpenModalityTrust composition v2 signature domain;
its modality is `voice`. Unsupported versions, mappings and unpinned profiles
are rejected. No audio, session secret or owner grant is exported.

The receiver persists exact challenges, consumed nonces, observed peer/request-ID
pairs and revoked issuers in SQLite. Replay fails after restart or reconnect;
reusing an ID with the same peer also fails under a fresh nonce. Failed binding
or authorization does not consume a valid challenge. Validity and permission are
checked while holding the receiver's write lock. The downstream application owns
its grant transaction and eventual effect semantics; this adapter cannot make a
remote effect atomic with either service's checks.

TLS and QUIC use the same mapping of the authenticated peer certificate and
locally unique call ID. This is a source-context binding, not a TLS exporter,
proof of proximity, relay prevention or transferable channel authentication.
Trust-root provisioning and mapping accounts between organizations remain
operator responsibilities. A trusted issuer can still lie about what it observed.

## Local verification and overhead

The transport fixtures use real mutually authenticated TLS and QUIC over local
audio samples; no provider account or hardware is needed. The tests cover changed
arguments, purpose, audience, principal and source metadata; stale/revoked grants;
issuer substitution; replay/reconnect; unsupported versions; lost responses; and
valid assertions denied for missing downstream permission. A deliberately naive
request-ID control accepts changed contexts that exact binding rejects.

Install the compatible core or expose its source tree for these optional tests:

```sh
PYTHONPATH=../open-modality-trust/core/src .venv/bin/python -m pytest -q tests/test_handoff.py
PYTHONPATH=../open-modality-trust/core/src .venv/bin/python scripts/benchmark_handoff.py \
  --runs 100 --output output/handoff-overhead-new.json
```

The benchmark requires a fresh output path. It records mapping, signing and
signature-verification overhead separately from transport latency, along with
synthetic request-ID versus context-digest controls. Results are exploratory
local measurements; historical transport and publication evidence is unchanged.
The standalone voice suite skips only shared-core interoperability cases when
that separate optional implementation is absent; observer-gating and explicit
missing-dependency tests still run. A dedicated interoperability CI job checks
out an exact published shared-core revision and requires its composition module
before running every handoff case, so the cross-repository checks cannot silently
skip because the optional dependency is absent.
