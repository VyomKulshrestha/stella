"""What each access-key plan opens: the one table every gate on the hosted server reads.

A key's `plan` is free text: `stella issue-key --plan ...` takes any name, and the billing webhook
stores the Merchant of Record's product name (Polar: `data.product.name`, else "standard"). So the
lookup is by name, case-insensitive, and any name not listed below is a paid plan with full Pro
access. That keeps every paid key issued before plans existed exactly as it was. Only "free" is
restricted.
"""

from __future__ import annotations

from dataclasses import dataclass

OFFER_URL = "https://dovellabs.si/stella/pro"


@dataclass(frozen=True)
class Plan:
    name: str                   # the access class: "admin", "pro" or "free"
    label: str                  # shown on the web view
    early_access: bool          # studies in early access or unpublished
    sealed_runs: bool           # runs on sealed scenarios, under their aliases (booleans and counts)
    exports: bool               # signed evidence exports
    changes: bool               # the changes feed, its JSON and its Atom URL
    readiness: bool             # readiness records
    sets: bool                  # the sealed-set list and released set packages
    vault_quota_mb: int | None  # None: the server setting (STELLA_VAULT_QUOTA_MB, default 200)
    vault_retention_days: int | None  # None: the server setting (STELLA_VAULT_RETENTION_DAYS, default 365)


_FULL = dict(early_access=True, sealed_runs=True, exports=True, changes=True, readiness=True, sets=True,
             vault_quota_mb=None, vault_retention_days=None)

PLANS: dict[str, Plan] = {
    "admin": Plan("admin", "Admin", **_FULL),
    "pro": Plan("pro", "Stella Pro", **_FULL),
    "free": Plan("free", "Free key", early_access=False, sealed_runs=False, exports=False, changes=False,
                 readiness=False, sets=False, vault_quota_mb=20, vault_retention_days=90),
}

# Plan names in use, by the access class they get. "standard" is the default of `issue-key` and of the
# billing webhook when the product has no name; "pro" is what the operating notes issue. Any other
# name (a Polar product name such as "Stella Pro", a Lab cohort's plan) also maps to "pro".
NAMES: dict[str, str] = {"admin": "admin", "free": "free", "standard": "pro", "pro": "pro"}

# What a free key does not open, in the words used on pages and in JSON.
NOT_IN_FREE = {
    "early_access": "studies in early access or not yet published",
    "sealed_runs": "per-run evidence for runs on sealed scenarios",
    "exports": "signed evidence exports",
    "changes": "the changes feed and its Atom URL",
    "readiness": "readiness records",
    "sets": "sealed-set details and released set packages",
}
IN_FREE = [
    "public studies",
    "per-run evidence and ledgers for runs on open scenarios in public studies",
    "the evidence vault: 20 MB, contents kept 90 days, integrity records kept permanently",
    "key replacement",
]


# Plan names the admin issue path accepts without an override (keys are issued by hand, so a typo such
# as "fre" must not silently become a full Pro key). Billing is not checked: it stores the product name.
ISSUE_PLANS = ("free", "pro", "standard", "lab")


def issue_plan(name: str, custom: bool = False) -> tuple[str | None, str | None]:
    """(plan name to store, None) for the admin issue path, or (None, error message). A listed name is
    stored in lower case; any other name needs `custom` and is stored as given (trimmed)."""
    plan = (name or "").strip()
    if plan.lower() in ISSUE_PLANS:
        return plan.lower(), None
    if custom and plan:
        return plan, None
    return None, (f"unknown plan {plan!r}; use one of {', '.join(ISSUE_PLANS)}, or pass the custom-plan "
                  "override (--custom-plan, or \"custom_plan\": true) to issue a plan with another name "
                  "(any name other than free gets full Pro access)")


def plan_for(name: str | None) -> Plan:
    """The access a key with this plan name gets. Unknown names are paid plans (full Pro)."""
    return PLANS[NAMES.get((name or "").strip().lower(), "pro")]


def pro_only(what: str) -> dict[str, str]:
    """The JSON body for something a free key does not open."""
    return {"error": f"Included in Stella Pro. The free key does not include {what}.",
            "plan": "free", "offer": OFFER_URL}
