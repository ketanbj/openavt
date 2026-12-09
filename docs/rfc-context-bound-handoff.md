# RFC: Mapping authenticated voice requests to a multimodal handoff

Status: optional local adapter implemented; [implementation and evaluation](handoff.md). 2026-12-08.

## Research question

Can the existing authenticated voice request and authorization boundary contribute independently appraised context to a later visual or tactile interaction without transferring authority by implication? OpenAVT remains an independent implementation; this RFC does not presume it already implements the shared profile.

## Proposed adapter

- Start with the server-verified protected request, not speech recognition output or an agent-provided transcript. Define a versioned adapter mapping request ID, verified principal, audience, action/resource, purpose and canonical arguments to the shared action digest. Document any fields that have no existing equivalent and require explicit binding rather than inferring them.
- Bind a fresh handoff challenge and composition profile digest to a server-issued, signed assertion following successful verification. Include a distinct issuer, modality, validity window and nonce. Do not export raw audio, session secrets or the owner grant.
- Define the narrow assertion semantics: an authenticated protected voice request matching the recorded context was observed. TLS/QUIC authentication does not prove speaker intent, physical presence or that an external action completed.
- Re-appraise the receiving side's grant independently for its exact action. Do not treat an allowed voice response, a successful transport connection or an unknown request outcome as an authorization token.
- Keep existing voice-only request handling unchanged. The first shared composition experiment is sight+tactile; voice mapping is a separate increment governed by the [umbrella RFC](https://github.com/ketanbj/open-modality-trust/blob/research/context-bound-handoff-20261208/docs/rfc-context-bound-handoff.md).

## Acceptance and evaluation

Use local authenticated transport fixtures. Compare a naive request-ID handoff (simulation only) with exact context binding. Cover altered arguments/purpose/audience, different principal, reused IDs/nonces, stale and revoked grants, issuer substitution, reconnect/replay, uncertain execution outcome, and a valid handoff that still fails for missing downstream authorization. Verify existing request and policy tests remain compatible; measure mapping and signature overhead independently of transport latency.

Open questions: the mapping for purpose and customer identity, trust-root provisioning, channel binding semantics across TLS/QUIC, and relay limits. The downstream verifier must reject unsupported profile versions. No provider calls or hardware validation are required for this first design.
