from .core import WarrantVerifier, WarrantResult, WarrantError, jcs, action_hash

__all__ = ["WarrantVerifier", "WarrantResult", "WarrantError", "jcs", "action_hash",
           "LocalWarrantVerifier", "LocalCheck", "VerifyContext", "IssuerError", "MandateError", "verify_action",
           "record_body", "record_hash", "build_record", "sign_record_as_verifier"]

_LOCAL = set(__all__[5:])


def __getattr__(name):
    # The local verifier is imported on first use, so the hosted one keeps working without it being loaded.
    if name in _LOCAL:
        from . import local
        return getattr(local, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
