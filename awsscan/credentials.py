"""Checking the AWS keys typed into the dashboard.

Keys only ever live in memory. They are never written to disk or logs.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass, field

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ConnectTimeoutError, EndpointConnectionError

_ACCESS_KEY_ID = re.compile(r"^[A-Z0-9]{16,128}$")
_SECRET_KEY = re.compile(r"^[A-Za-z0-9/+=]{16,128}$")
_SESSION_TOKEN = re.compile(r"^[A-Za-z0-9/+=]{16,8192}$")

_STS_CONFIG = Config(connect_timeout=10, read_timeout=20, retries={"total_max_attempts": 2, "mode": "standard"})


class CredentialError(ValueError):
    """A problem with the keys, explained in plain words for the user."""


@dataclass(frozen=True)
class AwsKeys:
    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)

    @property
    def masked_id(self) -> str:
        return f"{self.access_key_id[:4]}…{self.access_key_id[-4:]}"

    @property
    def is_temporary(self) -> bool:
        return self.session_token is not None


@dataclass(frozen=True)
class Identity:
    account_id: str
    arn: str
    user_id: str

    @property
    def is_root(self) -> bool:
        return self.arn.endswith(":root")

    @property
    def name(self) -> str:
        if self.is_root:
            return "root user"
        return self.arn.split(":", 5)[-1]


def parse_keys(access_key_id: str, secret_access_key: str, session_token: str | None = None) -> AwsKeys:
    """Clean up pasted values and catch obvious mistakes before calling AWS."""
    access_key_id = (access_key_id or "").strip()
    secret_access_key = (secret_access_key or "").strip()
    # Long session tokens often get pasted with line breaks.
    session_token = re.sub(r"\s+", "", session_token or "") or None

    if not access_key_id:
        raise CredentialError("Enter the access key ID.")
    if not _ACCESS_KEY_ID.match(access_key_id):
        raise CredentialError(
            "The access key ID doesn't look right. It's usually 20 capital letters and numbers "
            "starting with AKIA (normal keys) or ASIA (temporary keys)."
        )
    if not secret_access_key:
        raise CredentialError("Enter the secret access key.")
    if not _SECRET_KEY.match(secret_access_key):
        raise CredentialError(
            "The secret access key doesn't look right. It's usually 40 characters long. "
            "Copy it again without extra spaces."
        )
    if session_token and not _SESSION_TOKEN.match(session_token):
        raise CredentialError("The session token doesn't look right. Copy it again in full.")
    if access_key_id.startswith("ASIA") and not session_token:
        raise CredentialError(
            "Keys that start with ASIA are temporary and also need the session token."
        )
    return AwsKeys(access_key_id, secret_access_key, session_token)


def verify_keys(keys: AwsKeys) -> Identity:
    """Ask AWS who these keys belong to (STS GetCallerIdentity).

    GetCallerIdentity needs no IAM permissions, so it works for any valid key.
    """
    try:
        sts = boto3.session.Session(
            aws_access_key_id=keys.access_key_id,
            aws_secret_access_key=keys.secret_access_key,
            aws_session_token=keys.session_token,
        ).client("sts", region_name="us-east-1", config=_STS_CONFIG)
        response = sts.get_caller_identity()
    except ClientError as error:
        raise CredentialError(_explain_client_error(error)) from None
    except (EndpointConnectionError, ConnectTimeoutError):
        raise CredentialError("Couldn't reach AWS. Check your internet connection and try again.") from None
    except BotoCoreError as error:
        raise CredentialError(f"AWS couldn't check these keys ({type(error).__name__}).") from None
    return Identity(account_id=response["Account"], arn=response["Arn"], user_id=response["UserId"])


def _explain_client_error(error: ClientError) -> str:
    code = error.response.get("Error", {}).get("Code", "")
    if code in ("InvalidClientTokenId", "UnrecognizedClientException"):
        return (
            "AWS doesn't recognize this access key ID. Check that you copied it correctly "
            "and that the key is still active."
        )
    if code == "SignatureDoesNotMatch":
        return "The secret access key doesn't match this access key ID."
    if code in ("ExpiredToken", "ExpiredTokenException", "RequestExpired"):
        return "These temporary keys have expired. Create new ones and try again."
    if code == "InvalidToken":
        return "The session token isn't valid for these keys."
    return f"AWS rejected these keys (error code: {code or 'unknown'})."


@dataclass
class PendingScan:
    keys: AwsKeys = field(repr=False)
    identity: Identity
    regions: list[str]
    pt_mode: bool = False
    created: float = field(default_factory=lambda: time.monotonic())


class PendingScans:
    """Holds checked keys in memory between "Check keys" and "Start scan".

    The browser only gets a random token, never the keys. Entries are
    single-use and expire after a few minutes.
    """

    def __init__(self, ttl_seconds: int = 600):
        self._ttl = ttl_seconds
        self._items: dict[str, PendingScan] = {}
        self._lock = threading.Lock()

    def add(self, keys: AwsKeys, identity: Identity, regions: list[str], pt_mode: bool = False) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            self._items[token] = PendingScan(keys, identity, regions, pt_mode)
        return token

    def get(self, token: str) -> PendingScan | None:
        with self._lock:
            self._purge()
            return self._items.get(token)

    def pop(self, token: str) -> PendingScan | None:
        with self._lock:
            self._purge()
            return self._items.pop(token, None)

    def _purge(self) -> None:
        now = time.monotonic()
        for token in [t for t, item in self._items.items() if now - item.created > self._ttl]:
            del self._items[token]
