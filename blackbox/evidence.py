"""Evidence labels, taken from the Ferrum-OS deployment spec.

`reported` (what the agent says) and `observed` (what the machine saw) must never be merged.
"""

from enum import Enum


class Label(str, Enum):
    REPORTED = "reported"
    OBSERVED = "observed"
    INFERRED = "inferred"
    PREDICTED = "predicted"
    TESTED = "tested"
    AUTHORIZED = "authorized"
    EXECUTED = "executed"
    VERIFIED = "verified"
    UNKNOWN = "unknown"
