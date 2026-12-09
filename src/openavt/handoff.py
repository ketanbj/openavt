"""Optional server-observed request mapping to the shared composition profile.

Install a compatible OpenModalityTrust core separately. No audio/authority code
imports this module, and an assertion conveys observation, never permission.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from dataclasses import dataclass

MAPPING = "openavt-context/1"
SEMANTICS = "authenticated-protected-request-observed"


def _shared():
    try:
        from modality_trust import composition, crypto
        from modality_trust.gateway import Action
    except ImportError as error:
        raise RuntimeError(
            "voice handoff requires a compatible OpenModalityTrust composition core"
        ) from error
    return crypto, composition, Action


@dataclass(frozen=True, init=False)
class VoiceContext:
    """Immutable explicit mapping from a protected request and verified identity.

    The server's mapper derives principal from verified policy claims and pins
    audience/purpose. The gateway supplies the authenticated peer and call ID.
    Source metadata has no shared Action equivalent, so it is bound separately
    by context_digest rather than inserted into application arguments.
    """

    _encoded: bytes

    def __init__(self, *, request, peer: bytes, call_id: str, principal: str, audience: str, purpose: str):
        crypto, _composition, Action = _shared()
        if type(peer) is not bytes or not peer:
            raise ValueError("an authenticated peer certificate is required")
        action = Action(principal, request.action, request.resource, purpose, request.arguments)
        document = dict(
            mapping=MAPPING,
            request_id=crypto.identifier(request.id),
            customer=crypto.identifier(request.customer),
            audience=crypto.identifier(audience),
            call_id=crypto.identifier(call_id),
            peer_sha256=hashlib.sha256(peer).hexdigest(),
            action=action.document,
        )
        object.__setattr__(self, "_encoded", crypto.canonical(document))

    @property
    def document(self) -> dict:
        crypto, _composition, _Action = _shared()
        return crypto.unpack(self._encoded)

    @property
    def action_digest(self) -> str:
        crypto, _composition, _Action = _shared()
        return crypto.digest(self.document["action"])

    @property
    def digest(self) -> str:
        return hashlib.sha256(self._encoded).hexdigest()


def _validate_challenge(challenge, context: VoiceContext, *, now: int):
    crypto, _composition, _Action = _shared()
    crypto.exact(
        challenge,
        (
            "v",
            "modality",
            "audience",
            "interaction_id",
            "nonce",
            "request_digest",
            "context_digest",
            "profile_digest",
            "issued_at",
            "expires_at",
        ),
    )
    if type(challenge["v"]) is not int or challenge["v"] != 2 or challenge["modality"] != "voice":
        raise ValueError("unsupported voice handoff profile")
    for key in ("audience", "interaction_id", "nonce"):
        crypto.identifier(challenge[key])
    for key in ("request_digest", "context_digest", "profile_digest"):
        value = challenge[key]
        if type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("invalid handoff digest")
    start, end = crypto.integer(challenge["issued_at"]), crypto.integer(challenge["expires_at"])
    if not start <= now < end or not 1 <= end - start <= 120:
        raise ValueError("handoff challenge is not current")
    if (
        challenge["audience"] != context.document["audience"]
        or challenge["request_digest"] != context.action_digest
        or challenge["context_digest"] != context.digest
    ):
        raise ValueError("handoff context mismatch")


class VoiceHandoffIssuer:
    """Gateway observer issuing assertions after live request authorization.

    mapper(session, request, verified_claims) returns VoiceContext; challenge
    obtains a fresh challenge from the downstream receiver; emit stores/sends
    the assertion outside the voice response. All three callbacks are explicit
    trusted application configuration, never values obtained from a model.
    """

    def __init__(self, signer, *, mapper, challenge, emit, clock=None):
        import time

        if not all(callable(value) for value in (mapper, challenge, emit)):
            raise ValueError("explicit mapper, receiver challenge and assertion sink are required")
        self.signer, self.mapper, self.challenge, self.emit = signer, mapper, challenge, emit
        self.clock = clock or (lambda: int(time.time()))

    async def __call__(self, session, request, claims):
        crypto, composition, _Action = _shared()
        peer = session.peer_certificate  # Fails unless the TLS/QUIC session remains verified.
        context = self.mapper(session, request, claims)
        if not isinstance(context, VoiceContext):
            raise ValueError("the server mapper must return a VoiceContext")
        document = context.document
        if (
            document["request_id"] != request.id
            or document["customer"] != request.customer
            or document["call_id"] != session.call_id
            or document["peer_sha256"] != hashlib.sha256(peer).hexdigest()
            or document["action"]["action"] != request.action
            or document["action"]["resource"] != request.resource
            or crypto.canonical(document["action"]["arguments"]) != crypto.canonical(request.arguments)
        ):
            raise ValueError("mapped context is not this authenticated request")
        challenge = await self.challenge(context)
        _validate_challenge(challenge, context, now=crypto.integer(self.clock()))
        assertion = composition.sign(
            self.signer,
            "voice-handoff",
            dict(challenge=challenge, context=document, semantics=SEMANTICS),
        )
        await self.emit(assertion, context)


class VoiceHandoffReceiver:
    """Durable challenge/replay gate for an optional voice observation.

    Acceptance requires a separate, current downstream authorization decision.
    The returned observation is not a shared composition stage or effect receipt.
    The trusted synchronous authorizer must check the exact Action and its own
    grant expiry/revocation. It must not treat this assertion as a grant.
    """

    def __init__(self, database, *, profile, issuers, clock=None):
        import time

        crypto, composition, Action = _shared()
        if not isinstance(profile, composition.CompositionProfile):
            raise ValueError("a supported composition profile is required")
        document = profile.document
        if type(document.get("v")) is not int or document["v"] != 2:
            raise ValueError("unsupported composition profile version")
        # Reconstruct an immutable supported profile instead of trusting a
        # caller's digest label or retaining caller-owned source metadata.
        self.profile = composition.CompositionProfile(
            Action(**document["action"]),
            document["audience"],
            policy_version=document["policy_version"],
            permitted_assumptions=document["permitted_assumptions"],
        )
        if crypto.canonical(document) != crypto.canonical(self.profile.document):
            raise ValueError("unsupported composition profile")
        self.database, self.audience = str(database), self.profile.document["audience"]
        if self.database == ":memory:":
            raise ValueError("voice handoff requires a durable replay database")
        self.profile_digest = self.profile.digest
        self.request_digest = self.profile.document["request_digest"]
        self.issuers = dict(issuers)
        for issuer in self.issuers:
            crypto.identifier(issuer)
        self.clock = clock or (lambda: int(time.time()))
        with self._connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS voice_challenges (
                    nonce TEXT PRIMARY KEY, document BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS voice_revoked_issuers (issuer TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS voice_sources (
                    peer TEXT NOT NULL, request_id TEXT NOT NULL, PRIMARY KEY(peer, request_id));
            """)

    @contextmanager
    def _connect(self):
        import sqlite3

        connection = sqlite3.connect(self.database, timeout=10)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _current(self, challenge, context):
        crypto, _composition, _Action = _shared()
        try:
            _validate_challenge(challenge, context, now=crypto.integer(self.clock()))
        except (ValueError, TypeError, KeyError) as error:
            raise PermissionError("voice handoff is not current") from error

    def challenge(self, context: VoiceContext, *, ttl=30):
        import secrets

        crypto, _composition, _Action = _shared()
        crypto.integer(ttl, 1, 120)
        if context.document["audience"] != self.audience or context.action_digest != self.request_digest:
            raise ValueError("context does not match the pinned composition profile")
        now = crypto.integer(self.clock())
        challenge = dict(
            v=2,
            modality="voice",
            audience=self.audience,
            interaction_id=secrets.token_hex(16),
            nonce=secrets.token_hex(16),
            request_digest=context.action_digest,
            context_digest=context.digest,
            profile_digest=self.profile_digest,
            issued_at=now,
            expires_at=now + ttl,
        )
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO voice_challenges(nonce, document) VALUES (?, ?)",
                (challenge["nonce"], crypto.canonical(challenge)),
            )
        return challenge

    def revoke_issuer(self, issuer):
        crypto, _composition, _Action = _shared()
        with self._connect() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO voice_revoked_issuers VALUES (?)", (crypto.identifier(issuer),)
            )

    def accept(self, assertion: bytes, context: VoiceContext, *, authorize=None):
        """Appraise exact context, recheck downstream permission, consume once.

        No handler is called and no external effect is claimed. Authorization and
        an eventual effect need the downstream application's own commit semantics.
        """
        crypto, composition, Action = _shared()
        try:
            protected = composition.verify(assertion, self.issuers, "voice-handoff")
            body = protected["body"]
            crypto.exact(body, ("challenge", "context", "semantics"))
            if body["semantics"] != SEMANTICS or crypto.canonical(body["context"]) != context._encoded:
                raise ValueError("unexpected handoff semantics or context")
            challenge = body["challenge"]
            _validate_challenge(challenge, context, now=crypto.integer(self.clock()))
            if (
                challenge["audience"] != self.audience
                or challenge["profile_digest"] != self.profile_digest
                or context.action_digest != self.request_digest
            ):
                raise ValueError("unconfigured audience, action or composition profile")
            document = context.document
            if document["mapping"] != MAPPING:
                raise ValueError("unsupported voice mapping")
            action = Action(**document["action"])
        except (ValueError, TypeError, KeyError) as error:
            raise PermissionError("invalid voice handoff") from error
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._current(challenge, context)
            row = connection.execute(
                "SELECT document, used FROM voice_challenges WHERE nonce=?", (challenge["nonce"],)
            ).fetchone()
            if row is None or row[0] != crypto.canonical(challenge) or row[1]:
                raise PermissionError("unknown or consumed voice challenge")
            if connection.execute(
                "SELECT 1 FROM voice_revoked_issuers WHERE issuer=?", (protected["issuer"],)
            ).fetchone():
                raise PermissionError("voice issuer revoked")
            source = (document["peer_sha256"], document["request_id"])
            if connection.execute(
                "SELECT 1 FROM voice_sources WHERE peer=? AND request_id=?", source
            ).fetchone():
                raise PermissionError("voice request already observed")
            if not callable(authorize) or authorize(action) is not True:
                raise PermissionError("independent downstream authorization required")
            # A slow authorizer must not carry an assertion beyond its validity.
            self._current(challenge, context)
            connection.execute("INSERT INTO voice_sources VALUES (?, ?)", source)
            connection.execute("UPDATE voice_challenges SET used=1 WHERE nonce=?", (challenge["nonce"],))
        return dict(
            semantics=SEMANTICS,
            mapping=MAPPING,
            request_digest=context.action_digest,
            context_digest=context.digest,
            profile_digest=self.profile_digest,
            issuer=protected["issuer"],
            modality="voice",
        )
