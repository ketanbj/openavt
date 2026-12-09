"""Optional voice handoff: authenticated observation is never downstream authority."""

import asyncio
import builtins
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from types import SimpleNamespace

import numpy as np
import pytest

from openavt import Gateway, Identity, VoiceSession
from openavt.gateway import Request
from openavt.handoff import MAPPING, SEMANTICS, VoiceContext, VoiceHandoffIssuer, VoiceHandoffReceiver
from openavt.pki import issue_certificates
from openavt.session import RequestOutcomeUnknown


@pytest.fixture
def shared():
    # The shared profile is a separate opt-in source installation. Voice-only CI
    # still exercises all observer-gating tests and the missing-dependency path.
    crypto = pytest.importorskip("modality_trust.crypto")
    composition = pytest.importorskip("modality_trust.composition")
    return crypto, composition


def request(**changes):
    values = dict(
        id="request-1",
        action="order.read",
        resource="order-1",
        customer="alice",
        arguments={"item": 1},
        nonce="voice-nonce",
        grant="private-owner-grant",
    )
    values.update(changes)
    return Request(**values)


def context(**changes):
    values = dict(
        request=request(),
        peer=b"verified-certificate",
        call_id="call-1",
        principal="alice",
        audience="target.example",
        purpose="read-order",
    )
    values.update(changes)
    return VoiceContext(**values)


@pytest.fixture
def receiver(tmp_path, shared):
    crypto, composition = shared
    from modality_trust.gateway import Action

    signer = crypto.Signer.generate("voice-server")
    profile = composition.CompositionProfile(Action(**context().document["action"]), "target.example")
    now = [100]
    target = VoiceHandoffReceiver(
        tmp_path / "handoff.sqlite3",
        profile=profile,
        issuers={signer.issuer: signer.public_key},
        clock=lambda: now[0],
    )
    return target, signer, now


def assertion(target, signer, observed, shared, **changes):
    _, composition = shared
    body = dict(challenge=target.challenge(observed), context=observed.document, semantics=SEMANTICS)
    body.update(changes)
    return composition.sign(signer, "voice-handoff", body)


def test_mapping_is_exact_immutable_and_matches_shared_action(shared):
    from modality_trust.gateway import Action

    source = request(arguments={"name": "caf\u00e9", "nested": [1, {"ok": True}]})
    observed = context(request=source)
    expected = Action("alice", "order.read", "order-1", "read-order", source.arguments)
    assert observed.action_digest == expected.digest
    source.arguments["nested"].append("later mutation")
    assert observed.action_digest == expected.digest
    public = observed.document
    public["action"]["arguments"]["name"] = "tampered"
    assert observed.document["action"]["arguments"]["name"] == "caf\u00e9"
    assert observed.document["mapping"] == MAPPING
    assert "private-owner-grant" not in json.dumps(observed.document)
    assert "voice-nonce" not in json.dumps(observed.document)


@pytest.mark.parametrize("arguments", [{"float": 1.25}, {"huge": 2**54}, {"object": object()}])
def test_mapping_rejects_noncanonical_arguments(shared, arguments):
    with pytest.raises(ValueError):
        context(request=request(arguments=arguments))


def test_optional_core_dependency_failure_is_explicit(monkeypatch):
    original = builtins.__import__

    def missing(name, *args, **kwargs):
        if name.startswith("modality_trust"):
            raise ImportError("not installed")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(RuntimeError, match="compatible OpenModalityTrust"):
        context()
    assert Gateway(Policy()).on_verified is None


@pytest.mark.parametrize(
    "changes",
    [
        {"purpose": "other-purpose"},
        {"principal": "bob"},
        {"audience": "other-target"},
        {"request": request(arguments={"item": 2})},
        {"request": request(resource="order-2")},
        {"request": request(action="order.change")},
        {"request": request(customer="bob")},
        {"request": request(id="request-2")},
        {"peer": b"other-peer"},
        {"call_id": "reconnected"},
    ],
)
def test_exact_binding_rejects_request_id_only_handoff(receiver, shared, changes):
    target, signer, _ = receiver
    observed = context()
    token = assertion(target, signer, observed, shared)
    changed = context(**changes)
    # Deliberately naive control: IDs alone accept most altered contexts.
    naive = observed.document["request_id"] == changed.document["request_id"]
    if "request" not in changes or changes["request"].id == "request-1":
        assert naive
    with pytest.raises(PermissionError):
        target.accept(token, changed, authorize=lambda action: True)
    assert target.accept(token, observed, authorize=lambda action: True)["semantics"] == SEMANTICS


def test_downstream_authority_is_independent_and_missing_denial_does_not_burn_challenge(receiver, shared):
    target, signer, now = receiver
    observed = context()
    token = assertion(target, signer, observed, shared)
    for authorizer in (None, lambda action: False, lambda action: {"allowed": True}):
        with pytest.raises(PermissionError, match="independent downstream"):
            target.accept(token, observed, authorize=authorizer)
    scope = dict(active=True, expires=101, digest=observed.action_digest)

    def authorize(action):
        return scope["active"] and now[0] < scope["expires"] and action.digest == scope["digest"]

    scope["active"] = False
    with pytest.raises(PermissionError):
        target.accept(token, observed, authorize=authorize)
    scope.update(active=True, expires=99)
    with pytest.raises(PermissionError):
        target.accept(token, observed, authorize=authorize)
    scope["expires"] = 101
    accepted = target.accept(token, observed, authorize=authorize)
    assert accepted["request_digest"] == observed.action_digest
    assert "permission" not in accepted and "grant" not in accepted and "effect" not in accepted


def test_replay_and_reused_source_ids_survive_reconnect_and_receiver_restart(receiver, shared):
    target, signer, now = receiver
    observed = context()
    token = assertion(target, signer, observed, shared)
    target.accept(token, observed, authorize=lambda action: True)
    restarted = VoiceHandoffReceiver(
        target.database,
        profile=target.profile,
        issuers=target.issuers,
        clock=lambda: now[0],
    )
    with pytest.raises(PermissionError, match="consumed"):
        restarted.accept(token, observed, authorize=lambda action: True)
    reconnect = context(call_id="new-call")
    fresh_token = assertion(restarted, signer, reconnect, shared)
    with pytest.raises(PermissionError, match="already observed"):
        restarted.accept(fresh_token, reconnect, authorize=lambda action: True)


def test_issuer_substitution_revocation_and_unsupported_profiles(receiver, shared):
    from modality_trust.gateway import Action

    crypto, composition = shared
    target, signer, _ = receiver
    observed = context()
    for other in (crypto.Signer.generate("other-server"), crypto.Signer.generate(signer.issuer)):
        with pytest.raises(PermissionError):
            target.accept(assertion(target, other, observed, shared), observed, authorize=lambda action: True)
    token = assertion(target, signer, observed, shared)
    target.revoke_issuer(signer.issuer)
    with pytest.raises(PermissionError, match="revoked"):
        target.accept(token, observed, authorize=lambda action: True)
    for version in (True, 1, 3):
        invalid = composition.CompositionProfile(
            Action(**observed.document["action"]),
            target.audience,
        )
        object.__setattr__(invalid, "_encoded", crypto.canonical(dict(invalid.document, v=version)))
        with pytest.raises(ValueError, match="unsupported"):
            VoiceHandoffReceiver(target.database, profile=invalid, issuers=target.issuers)
    body = crypto.unpack(token)["protected"]["body"]
    for changes in ({"v": 3}, {"profile_digest": "b" * 64}, {"nonce": "unknown"}):
        challenge = dict(body["challenge"], **changes)
        modified = composition.sign(signer, "voice-handoff", dict(body, challenge=challenge))
        with pytest.raises(PermissionError):
            target.accept(modified, observed, authorize=lambda action: True)


def test_stale_assertion_and_expiry_during_authorization(receiver, shared):
    target, signer, now = receiver
    observed = context()
    token = assertion(target, signer, observed, shared)
    now[0] = 130
    with pytest.raises(PermissionError):
        target.accept(token, observed, authorize=lambda action: True)
    now[0] = 100

    def slow_authorizer(action):
        now[0] = 130
        return True

    with pytest.raises(PermissionError):
        target.accept(token, observed, authorize=slow_authorizer)
    now[0] = 100
    assert target.accept(token, observed, authorize=lambda action: True)


class Policy:
    def __init__(self, failure=None):
        self.failure = failure
        self.used = set()

    async def challenge(self, peer):
        return "fresh-voice-nonce"

    async def authorize(self, peer, request):
        if self.failure == "stale" or request.grant in self.used:
            raise PermissionError("grant inactive")
        self.used.add(request.grant)
        return {"sub": request.customer, "scope": [request.action]}

    async def revalidate(self, peer, request, claims):
        if self.failure == "revoked":
            raise PermissionError("grant revoked after assessment")


class MemoryAudio:
    profile = "pcm"

    def __init__(self):
        self.started = asyncio.Event()

    async def start(self, receive, disconnected):
        self.receive = receive
        self.started.set()

    async def send(self, samples, kind="modem"):
        await self.peer.started.wait()
        for start in range(0, len(samples), 211):
            self.peer.receive(np.asarray(samples[start : start + 211], dtype=np.int16))
            await asyncio.sleep(0)

    async def close(self):
        pass


@asynccontextmanager
async def sessions(bundle, protocol):
    a, b = MemoryAudio(), MemoryAudio()
    a.peer, b.peer = b, a
    caller = VoiceSession(
        audio=a,
        identity=Identity.load(bundle),
        trust=bundle / "root.pem",
        expected_peer="desk.demo",
        protocol=protocol,
        handshake_timeout=5,
    )
    desk = VoiceSession(
        audio=b,
        identity=Identity.load(bundle, name="desk"),
        trust=bundle / "root.pem",
        server=True,
        protocol=protocol,
        handshake_timeout=5,
    )
    try:
        await asyncio.gather(caller.__aenter__(), desk.__aenter__())
        yield caller, desk
    finally:
        await asyncio.gather(caller.close(), desk.close())


@pytest.mark.parametrize("protocol", ["tls", "quic"])
@pytest.mark.parametrize("failure", ["stale", "revoked", "observer", "revoked-in-observer", None])
def test_gateway_observes_only_after_current_policy_and_observer_failure_prevents_handler(
    tmp_path, protocol, failure
):
    issue_certificates(tmp_path, rogue=False)

    async def scenario():
        seen, executed = [], []

        async def observe(session, source, claims):
            assert session.peer_certificate
            seen.append(source.id)
            if failure == "observer":
                raise RuntimeError("private observer secret")
            if failure == "revoked-in-observer":
                business.policy.failure = "revoked"

        async def handler(source, claims):
            executed.append(source.id)
            return {}

        business = Gateway(Policy(failure), on_verified=observe)
        business.register("order.read", validate=lambda source: None, handler=handler)
        async with sessions(tmp_path, protocol) as (caller, desk):
            serving = asyncio.create_task(business.serve(desk, limit=1))
            response = await caller.request(
                "order.read", resource="order-1", customer="alice", grant="secret"
            )
            await serving
            assert len(seen) == (0 if failure in ("stale", "revoked") else 1)
            assert len(executed) == (0 if failure else 1)
            assert "secret" not in json.dumps(response)

    asyncio.run(scenario())


@pytest.mark.parametrize("protocol", ["tls", "quic"])
def test_real_authenticated_request_emits_observation_even_when_result_is_unknown(
    tmp_path, receiver, shared, protocol
):
    target, signer, now = receiver
    bundle = tmp_path / "certificates"
    bundle.mkdir()
    issue_certificates(bundle, rogue=False)

    async def scenario():
        exported = []

        async def challenge(observed):
            return target.challenge(observed)

        async def emit(token, observed):
            exported.append((token, observed))

        issuer = VoiceHandoffIssuer(
            signer,
            mapper=lambda session, source, claims: VoiceContext(
                request=source,
                peer=session.peer_certificate,
                call_id=session.call_id,
                principal=claims["sub"],
                audience="target.example",
                purpose="read-order",
            ),
            challenge=challenge,
            emit=emit,
            clock=lambda: now[0],
        )
        business = Gateway(Policy(), on_verified=issuer)
        business.register(
            "order.read",
            validate=lambda source: None,
            handler=lambda source, claims: asyncio.sleep(0, result={}),
        )
        async with sessions(bundle, protocol) as (caller, desk):
            send = desk.channel.send_json

            async def disconnect(message):
                if message["type"] == "response":
                    caller._disconnected(ConnectionError("outcome unknown"))
                else:
                    await send(message)

            desk.channel.send_json = disconnect
            serving = asyncio.create_task(business.serve(desk, limit=1))
            with pytest.raises(RequestOutcomeUnknown):
                await caller.request(
                    "order.read",
                    resource="order-1",
                    customer="alice",
                    grant="private-owner-grant",
                    arguments={"item": 1},
                )
            await serving
        assert len(exported) == 1
        token, observed = exported[0]
        assert b"private-owner-grant" not in token
        with pytest.raises(PermissionError, match="independent downstream"):
            target.accept(token, observed)
        result = target.accept(
            token, observed, authorize=lambda action: action.digest == observed.action_digest
        )
        assert result["semantics"] == SEMANTICS and "effect" not in result

    asyncio.run(scenario())


def test_concurrent_acceptance_has_one_winner(receiver, shared):
    target, signer, _ = receiver
    observed = context()
    token = assertion(target, signer, observed, shared)

    def accept_once(_):
        try:
            target.accept(token, observed, authorize=lambda action: True)
            return "accepted"
        except PermissionError:
            return "denied"

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(accept_once, range(2))) == ["accepted", "denied"]


@pytest.mark.parametrize(
    "changes",
    [
        {"call_id": "other-call"},
        {"peer": b"other-peer"},
        {"request": request(id="other-id")},
        {"request": request(arguments={"item": 2})},
    ],
)
def test_issuer_cannot_map_a_different_source_request(receiver, changes):
    target, signer, now = receiver
    emitted = []

    async def challenge(observed):
        return target.challenge(observed)

    async def emit(token, observed):
        emitted.append(token)

    issuer = VoiceHandoffIssuer(
        signer,
        mapper=lambda session, source, claims: context(**changes),
        challenge=challenge,
        emit=emit,
        clock=lambda: now[0],
    )
    with pytest.raises(ValueError, match="not this authenticated request"):
        asyncio.run(
            issuer(
                SimpleNamespace(peer_certificate=b"verified-certificate", call_id="call-1"),
                request(),
                {"sub": "alice"},
            )
        )
    assert not emitted


def test_v1_signature_cannot_cross_into_voice_handoff(receiver, shared):
    crypto, _ = shared
    target, signer, _ = receiver
    observed = context()
    v2 = assertion(target, signer, observed, shared)
    body = crypto.unpack(v2)["protected"]["body"]
    with pytest.raises(PermissionError):
        target.accept(signer.sign("voice-handoff", body), observed, authorize=lambda action: True)


def test_receiver_rejects_action_not_bound_by_pinned_profile_even_with_authority(receiver, shared):
    target, signer, _ = receiver
    altered = context(request=request(arguments={"item": 2}))
    with pytest.raises(ValueError, match="pinned composition profile"):
        target.challenge(altered)
    # A configured voice signer cannot relabel another exact action with the
    # pinned profile digest, even if the downstream authorizer would allow it.
    _, composition = shared
    from modality_trust.gateway import Action

    other_profile = composition.CompositionProfile(Action(**altered.document["action"]), target.audience)
    other = VoiceHandoffReceiver(
        target.database, profile=other_profile, issuers=target.issuers, clock=target.clock
    )
    token = assertion(other, signer, altered, shared)
    body = shared[0].unpack(token)["protected"]["body"]
    body["challenge"]["profile_digest"] = target.profile_digest
    relabeled = composition.sign(signer, "voice-handoff", body)
    called = []

    def authority(action):
        called.append(action.digest)
        return True

    with pytest.raises(PermissionError) as denied:
        target.accept(relabeled, altered, authorize=authority)
    assert "action or composition profile" in str(denied.value.__cause__)
    assert not called
