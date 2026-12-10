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
    provider_ref: str      # the id the revoke/refund event will carry (subscription or order id)
    customer: str = ""
    plan: str = "standard"
    claim_ref: str = ""    # the id the buyer's post-checkout redirect carries (the key is derived
    #                        from this so /claim can recompute it); defaults to provider_ref.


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


class PolarAdapter(MoRAdapter):
    """Polar (polar.sh), which signs with the Standard Webhooks scheme:

        webhook-id, webhook-timestamp, webhook-signature: "v1,<base64>" (space-separated, 1+)
        signature = base64( HMAC-SHA256(key, f"{id}.{timestamp}.{raw_body}") )

    Polar is inconsistent about how the dashboard secret maps to `key` -- it changed derivation on
    2026-09-08, and generic Standard-Webhooks libraries fail on it -- so we accept a signature that
    matches under ANY of the plausible keys (full secret as UTF-8; the part after `whsec_` as UTF-8;
    that part base64-decoded), exactly as Polar's own SDK tolerates both. Always verify the RAW body.
    """

    name = "polar"
    # Issue on the payment (order.paid carries both the checkout id and, for a subscription, the
    # subscription id). Revoke on refund or subscription end. We deliberately do NOT issue on
    # subscription.active, so every issue has a checkout id to derive/claim the key from.
    ISSUE = {"order.paid", "order.created"}
    # Revoke only when access actually ends: a refund, or the subscription is revoked (at period end
    # or an immediate cancel). NOT on subscription.canceled -- that is a scheduled cancel where the
    # customer keeps access until the current period ends.
    REVOKE = {"order.refunded", "subscription.revoked"}

    def _candidate_keys(self, secret: str) -> list[bytes]:
        rest = secret[len("whsec_"):] if secret.startswith("whsec_") else secret
        keys = [secret.encode("utf-8"), rest.encode("utf-8")]
        try:
            keys.append(base64.b64decode(rest + "=" * (-len(rest) % 4)))
        except Exception:
            pass
        return keys

    def verify(self, secret: str, body: bytes, headers) -> bool:
        if not secret:
            return False
        wid = headers.get("webhook-id") or ""
        wts = headers.get("webhook-timestamp") or ""
        raw_sigs = (headers.get("webhook-signature") or "").split()
        if not (wid and wts and raw_sigs):
            return False
        signed = wid.encode("utf-8") + b"." + wts.encode("utf-8") + b"." + body
        tokens = [s.split(",", 1)[1] if "," in s else s for s in raw_sigs]
        for key in self._candidate_keys(secret):
            expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
            if any(hmac.compare_digest(expected, t) for t in tokens):
                return True
        return False

    def parse(self, payload: dict) -> FulfillmentEvent | None:
        typ = str(payload.get("type", "")).lower()
        data = payload.get("data") or {}
        # the handle a later refund/cancel will carry: the subscription id for a subscription,
        # otherwise the order id. Both issue and revoke resolve to the same value here.
        revoke_ref = str(data.get("subscription_id") or data.get("id") or "").strip()
        if typ in self.ISSUE:
            claim_ref = str(data.get("checkout_id") or revoke_ref).strip()
            if not (claim_ref and revoke_ref):
                return None
            cust = data.get("customer") or {}
            customer = (cust.get("email") if isinstance(cust, dict) else "") \
                or str(data.get("customer_email") or "")
            prod = data.get("product") or {}
            plan = str(prod["name"]) if isinstance(prod, dict) and prod.get("name") else "standard"
            return FulfillmentEvent("issue", revoke_ref, str(customer), plan, claim_ref=claim_ref)
        if typ in self.REVOKE:
            return FulfillmentEvent("revoke", revoke_ref) if revoke_ref else None
        return None


ADAPTERS: dict[str, type[MoRAdapter]] = {"generic": GenericHmacAdapter, "polar": PolarAdapter}


def fulfill(store, event: FulfillmentEvent, provider: str, derive_secret: str) -> dict:
    """Apply a parsed event to the store. Returns a small outcome dict (for logging and the webhook
    response) -- never the raw key, so it is not echoed back over the webhook channel.

    An event for a subscription or order whose key record was deleted on request (`Store.ref_deleted`) is
    acknowledged and ignored: a renewal, a replayed payment, a cancellation or a refund must not bring the
    customer's data back. The outcome then carries no reference, so the log line names nothing."""
    if store.ref_deleted(provider, event.provider_ref) or (
            event.claim_ref and store.ref_deleted(provider, event.claim_ref)):
        return {"action": event.action, "ignored": True, "note": "the key record was deleted on request"}
    if event.action == "issue":
        # An issue event without its own checkout id is a renewal (Polar: order.paid for the next period
        # carries the subscription id and no checkout id) or a replay. If the subscription already holds
        # an active key, that key stays the only one: minting a second key from the subscription id would
        # leave a key that /claim?ref=<subscription id> shows and that key replacement does not rotate.
        renewal = not event.claim_ref or event.claim_ref == event.provider_ref
        if renewal and store.active_keys_for_ref(provider, event.provider_ref):
            return {"action": "issue", "ref": event.provider_ref, "issued": False,
                    "note": "the subscription already has an active key"}
        raw = derive_key(derive_secret, event.claim_ref or event.provider_ref)
        store.issue_key(event.customer or "self-serve", plan=event.plan, provider=provider,
                        provider_ref=event.provider_ref, raw=raw)
        return {"action": "issue", "ref": event.provider_ref}
    if event.action == "revoke":
        revoked = store.revoke_key(event.provider_ref)
        return {"action": "revoke", "ref": event.provider_ref, "revoked": revoked}
    return {"action": event.action}
