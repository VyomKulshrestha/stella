"""Self-serve billing: turn a Merchant-of-Record webhook into issued / revoked access keys.

Stella never touches cards or moves money. A Merchant of Record (Polar, Lemon Squeezy, Paddle, ...)
runs checkout and is the legal seller; on a payment event it calls our webhook and we mint or revoke
an access key for the hosted `/private` namespace. Keys are DERIVED from the order reference with a
server-side secret (HMAC), so a replayed event is idempotent on the key hash, and the buyer can fetch
their key at `/claim?ref=<order>` without us ever storing the raw key.

Each MoR signs and shapes its webhooks differently, so the provider-specific part is an adapter.
`GenericHmacAdapter` is the reference: HMAC-SHA256 of the raw body in a header, plus a small neutral
JSON contract. A real provider is a subclass that overrides `parse` (and `verify`'s encoding if its
scheme differs). Everything here is test-mode scaffolding -- configure it with a provider's TEST
webhook secret; no live keys or real payments are handled by this code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass

from blackbox.hosted import KEY_PREFIX


@dataclass
class FulfillmentEvent:
    action: str            # "issue" | "revoke"
    provider_ref: str      # the MoR's order / subscription id (idempotency + the revoke handle)
    customer: str = ""
    plan: str = "standard"


def derive_key(secret: str, provider_ref: str) -> str:
    """A deterministic, unguessable access key for an order ref (needs the server-side secret)."""
    mac = hmac.new(secret.encode("utf-8"), b"key:" + provider_ref.encode("utf-8"), hashlib.sha256)
    return KEY_PREFIX + base64.urlsafe_b64encode(mac.digest()).decode("ascii").rstrip("=")


class MoRAdapter:
    """Provider-specific webhook handling. Subclass once per Merchant of Record."""

    name = "generic"
    sig_header = "X-Signature"

    def verify(self, secret: str, body: bytes, headers) -> bool:
        raise NotImplementedError

    def parse(self, payload: dict) -> FulfillmentEvent | None:
        raise NotImplementedError


class GenericHmacAdapter(MoRAdapter):
    """Reference adapter: HMAC-SHA256(secret, raw_body) hex in ``sig_header`` and a neutral payload::

        {"event": "purchase" | "refund", "order_id": "...", "customer": "...", "plan": "..."}

    Map your MoR's webhook to this shape (most allow custom data), or subclass and override ``parse``
    for the provider's native schema. Lemon Squeezy's ``X-Signature`` is exactly this HMAC-hex scheme;
    Polar and Paddle use their own header name and encoding, so override ``verify`` there.
    """

    PURCHASE = {"purchase", "order.paid", "order_created", "subscription.active", "subscription_created"}
    REFUND = {"refund", "order.refunded", "subscription.canceled", "subscription_cancelled"}

    def verify(self, secret: str, body: bytes, headers) -> bool:
        if not secret:
            return False
        sent = (headers.get(self.sig_header) or "").strip()
        expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        return bool(sent) and hmac.compare_digest(sent, expected)

    def parse(self, payload: dict) -> FulfillmentEvent | None:
        event = str(payload.get("event", "")).lower()
        ref = str(payload.get("order_id") or payload.get("subscription_id") or "").strip()
        if not ref:
            return None
        if event in self.PURCHASE:
            return FulfillmentEvent("issue", ref, str(payload.get("customer", "")),
                                    str(payload.get("plan", "standard")))
        if event in self.REFUND:
            return FulfillmentEvent("revoke", ref)
        return None


ADAPTERS: dict[str, type[MoRAdapter]] = {"generic": GenericHmacAdapter}


def fulfill(store, event: FulfillmentEvent, provider: str, derive_secret: str) -> str | None:
    """Apply a parsed event to the store. Returns the issued raw key on an issue, else None."""
    if event.action == "issue":
        raw = derive_key(derive_secret, event.provider_ref)
        store.issue_key(event.customer or "self-serve", plan=event.plan, provider=provider,
                        provider_ref=event.provider_ref, raw=raw)
        return raw
    if event.action == "revoke":
        store.revoke_key(event.provider_ref)
    return None
