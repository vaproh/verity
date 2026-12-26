"""Error codes, typed errors, and siteverify error mapping."""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Type

# Error codes mirroring the Go SDK and the middleware contract.
CODE_MISSING_TOKEN = "missing_token"
CODE_INVALID_TOKEN = "invalid_token"
CODE_TOKEN_EXPIRED_OR_USED = "token_expired_or_used"
CODE_ACTION_MISMATCH = "action_mismatch"
CODE_HOSTNAME_MISMATCH = "hostname_mismatch"
CODE_IP_MISMATCH = "ip_mismatch"
CODE_MISSING_REMOTE_IP = "missing_remoteip"
CODE_INSUFFICIENT_ASSURANCE = "insufficient_assurance"
CODE_LIMITED_ACCESS = "limited_access"
CODE_INVALID_SECRET = "invalid_secret"
CODE_VERIFICATION_FAILED = "verification_failed"
CODE_RATE_LIMITED = "rate_limited"
CODE_SERVER_UNREACHABLE = "server_unreachable"
CODE_INVALID_SERVER_RESPONSE = "invalid_server_response"
CODE_INVALID_CONFIG = "invalid_config"


class VerityError(Exception):
    """Base error raised by the Verity SDK and its integrations."""

    default_code = CODE_VERIFICATION_FAILED

    def __init__(
        self,
        message: str = "",
        *,
        code: Optional[str] = None,
        status_code: int = 0,
        error_codes: Optional[Sequence[str]] = None,
    ) -> None:
        self.code = code or self.default_code
        self.message = message or ""
        self.status_code = int(status_code or 0)
        self.error_codes: List[str] = list(error_codes or [])
        super().__init__(str(self))

    def __str__(self) -> str:
        if self.message:
            return f"verity: {self.code}: {self.message}"
        return f"verity: {self.code}"

    def to_dict(self) -> Dict[str, object]:
        """Return the standard JSON error body."""
        return {"error": {"code": self.code, "message": self.message}}


class MissingTokenError(VerityError):
    default_code = CODE_MISSING_TOKEN


class InvalidTokenError(VerityError):
    default_code = CODE_INVALID_TOKEN


class TokenExpiredOrUsedError(VerityError):
    default_code = CODE_TOKEN_EXPIRED_OR_USED


class ActionMismatchError(VerityError):
    default_code = CODE_ACTION_MISMATCH


class HostnameMismatchError(VerityError):
    default_code = CODE_HOSTNAME_MISMATCH


class IPMismatchError(VerityError):
    default_code = CODE_IP_MISMATCH


class MissingRemoteIPError(VerityError):
    default_code = CODE_MISSING_REMOTE_IP


class InsufficientAssuranceError(VerityError):
    default_code = CODE_INSUFFICIENT_ASSURANCE


class LimitedAccessError(VerityError):
    default_code = CODE_LIMITED_ACCESS


class InvalidSecretError(VerityError):
    default_code = CODE_INVALID_SECRET


class VerificationFailedError(VerityError):
    default_code = CODE_VERIFICATION_FAILED


class RateLimitedError(VerityError):
    default_code = CODE_RATE_LIMITED


class ServerUnreachableError(VerityError):
    default_code = CODE_SERVER_UNREACHABLE


class InvalidServerResponseError(VerityError):
    default_code = CODE_INVALID_SERVER_RESPONSE


class InvalidConfigError(VerityError):
    default_code = CODE_INVALID_CONFIG


_ERROR_CLASSES: Dict[str, Type[VerityError]] = {
    CODE_MISSING_TOKEN: MissingTokenError,
    CODE_INVALID_TOKEN: InvalidTokenError,
    CODE_TOKEN_EXPIRED_OR_USED: TokenExpiredOrUsedError,
    CODE_ACTION_MISMATCH: ActionMismatchError,
    CODE_HOSTNAME_MISMATCH: HostnameMismatchError,
    CODE_IP_MISMATCH: IPMismatchError,
    CODE_MISSING_REMOTE_IP: MissingRemoteIPError,
    CODE_INSUFFICIENT_ASSURANCE: InsufficientAssuranceError,
    CODE_LIMITED_ACCESS: LimitedAccessError,
    CODE_INVALID_SECRET: InvalidSecretError,
    CODE_VERIFICATION_FAILED: VerificationFailedError,
    CODE_RATE_LIMITED: RateLimitedError,
    CODE_SERVER_UNREACHABLE: ServerUnreachableError,
    CODE_INVALID_SERVER_RESPONSE: InvalidServerResponseError,
    CODE_INVALID_CONFIG: InvalidConfigError,
}


def error_from_code(
    code: str,
    message: str = "",
    *,
    status_code: int = 0,
    error_codes: Optional[Sequence[str]] = None,
) -> VerityError:
    """Create the typed error for ``code`` (or a generic VerityError)."""
    cls = _ERROR_CLASSES.get(code)
    if cls is None:
        return VerityError(message, code=code, status_code=status_code, error_codes=error_codes)
    return cls(message, status_code=status_code, error_codes=error_codes)


def map_siteverify_error_codes(codes: Sequence[str]) -> tuple:
    """Map raw siteverify ``error-codes`` to ``(sdk_code, message)``."""
    first = codes[0] if codes else ""
    if first in ("missing-input-secret", "invalid-input-secret"):
        return CODE_INVALID_SECRET, "site secret key was rejected by the verity server"
    if first == "missing-input-response":
        return CODE_MISSING_TOKEN, "missing verification token"
    if first == "invalid-input-response":
        return CODE_INVALID_TOKEN, "invalid verification token"
    if first == "timeout-or-duplicate":
        return CODE_TOKEN_EXPIRED_OR_USED, "verification token expired or was already used"
    if first == "action-mismatch":
        return CODE_ACTION_MISMATCH, "verification token was issued for a different action"
    if first == "ip-mismatch":
        return CODE_IP_MISMATCH, "verification token was issued for a different IP address"
    if first == "missing-input-remoteip":
        return CODE_MISSING_REMOTE_IP, "remoteip is required for this verification"
    if first:
        return CODE_VERIFICATION_FAILED, "verification failed: " + first
    return CODE_VERIFICATION_FAILED, "verification failed"


def status_for_code(code: str) -> int:
    """HTTP status used by middleware for an error code."""
    if code in (
        CODE_MISSING_TOKEN,
        CODE_INVALID_TOKEN,
        CODE_TOKEN_EXPIRED_OR_USED,
        CODE_ACTION_MISMATCH,
        CODE_HOSTNAME_MISMATCH,
        CODE_IP_MISMATCH,
        CODE_MISSING_REMOTE_IP,
        CODE_INSUFFICIENT_ASSURANCE,
        CODE_LIMITED_ACCESS,
        CODE_VERIFICATION_FAILED,
    ):
        return 403
    if code == CODE_RATE_LIMITED:
        return 429
    if code == CODE_INVALID_CONFIG:
        return 500
    return 502


def error_payload(error: VerityError) -> Dict[str, object]:
    """Default JSON failure payload ``{"error":{"code","message"}}``."""
    return error.to_dict()
