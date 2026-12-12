import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from awsscan import credentials
from awsscan.credentials import CredentialError, Identity, PendingScans, parse_keys, verify_keys
from tests.helpers import FAKE_KEY_ID, FAKE_SECRET


def test_parse_keys_cleans_pasted_values():
    keys = parse_keys(f"  {FAKE_KEY_ID} ", f" {FAKE_SECRET}\n", "")
    assert keys.access_key_id == FAKE_KEY_ID
    assert keys.secret_access_key == FAKE_SECRET
    assert keys.session_token is None
    assert keys.masked_id == "AKIA…MPLE"


def test_session_token_line_breaks_are_removed():
    keys = parse_keys("ASIAIOSFODNN7EXAMPLE", FAKE_SECRET, "FwoGZXIvYXdzE\nPr//////////wEaDN\n")
    assert keys.session_token == "FwoGZXIvYXdzEPr//////////wEaDN"
    assert keys.is_temporary


@pytest.mark.parametrize(
    "key_id, secret, token, message",
    [
        ("", FAKE_SECRET, "", "Enter the access key ID"),
        ("not-a-key", FAKE_SECRET, "", "access key ID doesn't look right"),
        (FAKE_KEY_ID, "", "", "Enter the secret access key"),
        (FAKE_KEY_ID, "short", "", "secret access key doesn't look right"),
        ("ASIAIOSFODNN7EXAMPLE", FAKE_SECRET, "", "need the session token"),
    ],
)
def test_parse_keys_rejects_bad_input(key_id, secret, token, message):
    with pytest.raises(CredentialError, match=message):
        parse_keys(key_id, secret, token)


def test_secret_is_not_in_repr():
    keys = parse_keys(FAKE_KEY_ID, FAKE_SECRET, "")
    assert FAKE_SECRET not in repr(keys)


@mock_aws
def test_verify_keys_returns_account():
    identity = verify_keys(parse_keys(FAKE_KEY_ID, FAKE_SECRET, ""))
    assert identity.account_id == "123456789012"
    assert not identity.is_root


def test_verify_keys_explains_aws_errors(monkeypatch):
    class Client:
        def get_caller_identity(self):
            raise ClientError({"Error": {"Code": "InvalidClientTokenId", "Message": "bad"}}, "GetCallerIdentity")

    class Session:
        def __init__(self, **kwargs):
            pass

        def client(self, *args, **kwargs):
            return Client()

    monkeypatch.setattr(credentials.boto3.session, "Session", Session)
    with pytest.raises(CredentialError, match="doesn't recognize this access key ID"):
        verify_keys(parse_keys(FAKE_KEY_ID, FAKE_SECRET, ""))


def test_root_identity():
    root = Identity(account_id="123456789012", arn="arn:aws:iam::123456789012:root", user_id="123456789012")
    user = Identity(account_id="123456789012", arn="arn:aws:iam::123456789012:user/scanner", user_id="AIDA")
    assert root.is_root and root.name == "root user"
    assert not user.is_root and user.name == "user/scanner"


def test_pending_scans_are_single_use_and_expire(monkeypatch):
    keys = parse_keys(FAKE_KEY_ID, FAKE_SECRET, "")
    identity = Identity("123456789012", "arn:aws:iam::123456789012:user/scanner", "AIDA")
    pending = PendingScans(ttl_seconds=600)
    token = pending.add(keys, identity, [])
    assert pending.get(token) is not None
    assert pending.pop(token) is not None
    assert pending.pop(token) is None

    clock = [1000.0]
    monkeypatch.setattr(credentials.time, "monotonic", lambda: clock[0])
    token = pending.add(keys, identity, [])
    clock[0] += 601
    assert pending.get(token) is None
