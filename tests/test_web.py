import html

import pytest
from moto import mock_aws

from awsscan import evidence
from awsscan.attackpath import BlastRadius, PrivEscPath, RoleChain
from awsscan.credentials import Identity
from awsscan.web import app as web_app
from tests.helpers import FAKE_KEY_ID, FAKE_SECRET, confirm_token, csrf_token, make_check, make_finding, seed_scan

TOKEN = "FwoGZXIvYXdzEPr//////////wEaDNFAKETOKENVALUE"


def verify(client, **fields):
    data = {"csrf_token": csrf_token(client), "access_key_id": FAKE_KEY_ID, "secret_access_key": FAKE_SECRET,
            "session_token": "", "region_mode": "all"}
    data.update(fields)
    return client.post("/scans/verify", data=data)


def test_rejects_requests_for_other_host_names(make_client):
    client = make_client()
    # DNS rebinding: a malicious site points its own name at 127.0.0.1.
    assert client.get("/", headers={"Host": "attacker.example"}).status_code == 400


def test_security_headers(make_client):
    response = make_client().get("/")
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    # "no-referrer" makes browsers send "Origin: null" on form posts, which broke the forms.
    assert response.headers["referrer-policy"] == "same-origin"


def test_forms_need_csrf_token_and_same_origin(make_client):
    client = make_client()
    form = {"access_key_id": FAKE_KEY_ID, "secret_access_key": FAKE_SECRET}
    assert client.post("/scans/verify", data=form).status_code == 403
    form["csrf_token"] = csrf_token(client)
    response = client.post("/scans/verify", data=form, headers={"Origin": "https://attacker.example"})
    assert response.status_code == 403


@pytest.mark.parametrize("origin", ["http://127.0.0.1:8000", "null", None])
def test_form_posts_from_the_dashboard_work(make_client, origin):
    """Browsers send the real origin, "null" (some privacy setups) or nothing. The token decides."""
    client = make_client()
    headers = {"Origin": origin} if origin else {}
    data = {"csrf_token": csrf_token(client), "access_key_id": FAKE_KEY_ID, "secret_access_key": FAKE_SECRET,
            "session_token": "", "region_mode": "all"}
    with mock_aws():
        response = client.post("/scans/verify", data=data, headers=headers)
    assert response.status_code == 200
    assert "Check this is the right account" in response.text


@mock_aws
def test_check_keys_shows_account_and_never_echoes_secrets(make_client):
    client = make_client()
    response = verify(client, access_key_id="ASIAIOSFODNN7EXAMPLE", session_token=TOKEN)
    assert response.status_code == 200
    assert "123456789012" in response.text
    assert "ASIA…MPLE" in response.text
    assert FAKE_SECRET not in response.text
    assert TOKEN not in response.text
    assert "ASIAIOSFODNN7EXAMPLE" not in response.text


def test_invalid_keys_show_error_without_secret(make_client):
    client = make_client()
    response = verify(client, secret_access_key="bad secret with spaces")
    assert response.status_code == 400
    assert "secret access key doesn't look right" in html.unescape(response.text)
    assert "bad secret with spaces" not in response.text
    assert FAKE_KEY_ID in response.text  # the key ID is kept to save retyping


@mock_aws
def test_confirmation_token_starts_one_scan_only(make_client):
    client = make_client()
    token = confirm_token(verify(client, region_mode="selected", regions=["eu-west-1", "us-east-1"]).text)
    form = {"csrf_token": csrf_token(client), "token": token}
    response = client.post("/scans/start", data=form)
    assert response.status_code == 303
    assert response.headers["location"] == "/scans/1"
    started = client.manager.started[0]
    assert started["keys"].secret_access_key == FAKE_SECRET
    assert started["regions"] == ["eu-west-1", "us-east-1"]
    assert client.post("/scans/start", data=form).status_code == 410


def test_root_keys_need_explicit_confirmation(make_client, monkeypatch):
    root = Identity(account_id="123456789012", arn="arn:aws:iam::123456789012:root", user_id="123456789012")
    monkeypatch.setattr(web_app, "verify_keys", lambda keys: root)
    client = make_client()
    page = verify(client)
    assert "These are root user keys" in page.text
    form = {"csrf_token": csrf_token(client), "token": confirm_token(page.text)}
    assert client.post("/scans/start", data=form).status_code == 400
    assert client.post("/scans/start", data={**form, "root_ack": "yes"}).status_code == 303


def test_region_choice_is_validated(make_client, monkeypatch):
    monkeypatch.setattr(web_app, "verify_keys", lambda keys: Identity("123456789012", "arn:aws:iam::1:user/a", "A"))
    client = make_client()
    assert "Pick at least one region" in verify(client, region_mode="selected").text
    assert "Unknown region" in verify(client, region_mode="selected", regions=["mars-north-1"]).text


def test_cannot_start_while_a_scan_runs(make_client, monkeypatch):
    monkeypatch.setattr(web_app, "verify_keys", lambda keys: Identity("123456789012", "arn:aws:iam::1:user/a", "A"))
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")], status="running")
    response = verify(client)
    assert response.status_code == 400
    assert "already running" in response.text
    assert client.get("/scans/1/report.docx").status_code == 409


def test_pages_render_and_escape_aws_data(make_client):
    client = make_client()
    evil = '<img src=x onerror="alert(1)">'
    public = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    ssh = make_check("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
                     "Security group does not allow SSH from the internet", "ec2", "high")
    findings = [
        make_finding(public, "bucket-a", name=evil),
        make_finding(public, "bucket-b", status="PASS"),
        make_finding(ssh, "sg-1", region="eu-west-1"),
        make_finding(ssh, "sg-2", muted=1),
    ]
    seed_scan(client.db, [public, ssh], findings)

    overview = client.get("/")
    assert overview.status_code == 200
    assert "S3 Bucket Is Publicly Accessible" in overview.text  # the problem, not the safe setting
    assert "safe setting" not in overview.text
    assert "Download Word report" in overview.text
    for url in ["/scans", "/scans/1", "/scans/1/issues?severity=critical", "/scans/1/results?status=all",
                "/scans/1/checks/s3_bucket_public_access", "/scans/1/problems"]:
        response = client.get(url)
        assert response.status_code == 200, url
        assert evil not in response.text, url
    detail = client.get("/scans/1/checks/s3_bucket_public_access")
    assert "&lt;img src=x" in detail.text
    assert "Failed for 1 resource" in detail.text
    assert "<h1>S3 Bucket Is Publicly Accessible</h1>" in detail.text
    assert "Prowler check: S3 bucket is not public" in detail.text
    # All results: failed rows name the problem, passed rows keep Prowler's safe-setting title.
    every = client.get("/scans/1/results?status=all").text
    assert "S3 Bucket Is Publicly Accessible" in every and "S3 bucket is not public" in every
    assert "Security Group Allows SSH (Port 22) From the Internet" in every
    # Search also finds checks by their problem heading.
    found = client.get("/scans/1/issues?q=publicly+accessible").text
    assert "S3 Bucket Is Publicly Accessible" in found
    assert "Security Group Allows SSH" not in found
    assert client.get("/scans/1/checks/../../etc").status_code == 404
    assert client.get("/scans/42").status_code == 404


def test_attack_paths_page_and_card(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    scan_id = seed_scan(client.db, [check], [make_finding(check, "bucket-a")], pt_mode=True)
    evil = '<img src=x onerror="alert(1)">'
    client.db.save_attack_paths(scan_id, [
        PrivEscPath("user", evil, "arn:aws:iam::123456789012:user/build-bot", "critical",
                    methods=["CreatePolicyVersion"], actions=["iam:CreatePolicyVersion"],
                    via=["inline policy edit"]).to_row(),
        PrivEscPath("role", "deployer", "arn:aws:iam::123456789012:role/deployer", "high",
                    methods=["PassRole+EC2"], actions=["iam:PassRole"], via=["managed policy Deploy"]).to_row(),
        RoleChain("user", "jump-user", "arn:aws:iam::123456789012:user/jump-user", "critical",
                  hops=[{"name": "ci-runner", "arn": "arn:r1", "trust": "trusts the whole account"},
                        {"name": "legacy-admin", "arn": "arn:r2", "trust": "trusts the whole account"}],
                  target_name="legacy-admin", target_arn="arn:r2", detail="...").to_row(),
        BlastRadius("app-server-role", "arn:aws:iam::123456789012:role/app-server-role", "high",
                    used_by=["EC2 instances (instance profile)"],
                    capabilities=["Read and write all S3 data"], detail="...").to_row(),
    ])
    # The scan page card summarises all three kinds and links to the attack paths.
    detail = client.get(f"/scans/{scan_id}").text
    assert "Attack paths" in detail
    assert "could raise their own privileges" in detail
    assert "role-assumption" in detail and "blast-radius" in detail
    assert f"/scans/{scan_id}/attack-paths" in detail
    # The page renders all three sections, newest severity first, and escapes AWS-supplied names.
    page = client.get(f"/scans/{scan_id}/attack-paths")
    assert page.status_code == 200
    assert "Privilege escalation" in page.text and "CreatePolicyVersion" in page.text and "PassRole+EC2" in page.text
    assert "Role assumption chains" in page.text and "jump-user" in page.text and "legacy-admin" in page.text
    assert "Blast radius" in page.text and "app-server-role" in page.text and "Read and write all S3 data" in page.text
    assert "Read-only analysis" in page.text
    assert evil not in page.text and "&lt;img src=x" in page.text
    # A still-running scan has no finished results, so the page refuses until it finishes.
    running = seed_scan(client.db, [check], [make_finding(check, "bucket-c")], status="running")
    assert client.get(f"/scans/{running}/attack-paths").status_code == 409


def test_normal_scan_hides_attack_paths_and_blocks_validation(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    scan_id = seed_scan(client.db, [check], [make_finding(check, "b")], pt_mode=False)
    # Even if attack paths exist in the DB, a non-PT scan behaves like the original VA tool.
    client.db.save_attack_paths(scan_id, [
        PrivEscPath("user", "x", "arn", "critical", methods=["CreatePolicyVersion"]).to_row()])
    assert "Attack paths" not in client.get(f"/scans/{scan_id}").text
    assert client.get(f"/scans/{scan_id}/validate").status_code == 400


def test_pt_mode_checkbox_flows_into_the_scan(make_client, monkeypatch):
    monkeypatch.setattr(web_app, "verify_keys",
                        lambda keys: Identity("123456789012", "arn:aws:iam::1:user/a", "A"))
    client = make_client()
    token = confirm_token(verify(client, pt_mode="on").text)
    client.post("/scans/start", data={"csrf_token": csrf_token(client), "token": token})
    assert client.manager.started[-1]["pt_mode"] is True


def test_scans_are_plain_va_by_default(make_client, monkeypatch):
    monkeypatch.setattr(web_app, "verify_keys",
                        lambda keys: Identity("123456789012", "arn:aws:iam::1:user/a", "A"))
    client = make_client()
    token = confirm_token(verify(client).text)  # no pt_mode field
    client.post("/scans/start", data={"csrf_token": csrf_token(client), "token": token})
    assert client.manager.started[-1]["pt_mode"] is False


def test_validation_requires_authorization_and_matching_account(make_client, monkeypatch):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    scan_id = seed_scan(client.db, [check], [make_finding(check, "b")], pt_mode=True)
    assert client.get(f"/scans/{scan_id}/validate").status_code == 200

    base = {"csrf_token": csrf_token(client), "access_key_id": FAKE_KEY_ID, "secret_access_key": FAKE_SECRET,
            "session_token": ""}
    # The authorisation box is mandatory, checked before any AWS call.
    no_auth = client.post(f"/scans/{scan_id}/validate", data=base)
    assert no_auth.status_code == 400 and "authorised" in html.unescape(no_auth.text)
    # Keys must belong to the scanned account.
    monkeypatch.setattr(web_app, "verify_keys",
                        lambda keys: Identity("999999999999", "arn:aws:iam::999999999999:user/a", "A"))
    mismatch = client.post(f"/scans/{scan_id}/validate", data={**base, "authorized": "yes"})
    assert mismatch.status_code == 400 and "belong to account" in mismatch.text


def test_validation_is_disabled_in_demo(make_client):
    client = make_client(demo=True)
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    scan_id = seed_scan(client.db, [check], [make_finding(check, "b")], pt_mode=True)
    page = client.get(f"/scans/{scan_id}/validate")
    assert page.status_code == 400 and "demo" in page.text.lower()


def test_check_page_uses_aligned_section_labels(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")])
    page = client.get("/scans/1/checks/s3_bucket_public_access")
    assert page.status_code == 200
    assert "<h2>Summary</h2>" in page.text
    assert "<h2>Impact</h2>" in page.text
    assert "<h2>Remediation</h2>" in page.text
    for old in ("What this check looks at", "Why it matters", "How to fix it"):
        assert old not in page.text, old


def test_report_download_asks_before_building(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")])
    # The "Download Word report" button leads to the options page, not straight to the file.
    options = client.get("/scans/1/report")
    assert options.status_code == 200
    assert "Include step-by-step fix instructions?" in options.text
    assert 'action="/scans/1/report.docx"' in options.text
    # Both choices produce a .docx (a ZIP, so it starts with PK).
    for steps in ("yes", "no"):
        download = client.get(f"/scans/1/report.docx?steps={steps}")
        assert download.status_code == 200
        assert download.content[:2] == b"PK"


def test_delete_button_in_history_removes_the_scan(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")])
    seed_scan(client.db, [check], [make_finding(check, "bucket-b")])
    history = client.get("/scans")
    assert history.status_code == 200
    assert 'action="/scans/1/delete"' in history.text and 'action="/scans/2/delete"' in history.text
    # Delete scan 1 from the history page.
    response = client.post("/scans/1/delete", data={"csrf_token": csrf_token(client)})
    assert response.status_code == 303 and response.headers["location"] == "/scans"
    assert client.db.get_scan(1) is None
    assert client.db.get_scan(2) is not None


def test_running_scan_cannot_be_deleted(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")], status="running")
    # No delete form for a running scan in the history, and the route refuses it.
    assert 'action="/scans/1/delete"' not in client.get("/scans").text
    assert client.post("/scans/1/delete", data={"csrf_token": csrf_token(client)}).status_code == 409
    assert client.db.get_scan(1) is not None


def test_status_endpoint_reports_progress(make_client):
    client = make_client()
    check = make_check("iam_root_mfa_enabled", "Root account has MFA enabled", "iam", "critical")
    seed_scan(client.db, [check], [make_finding(check, "root")], status="running")
    status = client.get("/scans/1/status").json()
    assert status["status"] == "running"
    assert status["failed"] == 1
    assert status["by_severity"]["critical"] == 1


def test_results_show_their_evidence(make_client):
    client = make_client()
    check = make_check("ec2_instance_imdsv2_enabled", "EC2 instance has IMDSv2 enabled and required", "ec2", "high")
    evil = '<img src=x onerror="alert(1)">'
    digest, text = evidence.prepare({"http_tokens": "optional", "http_endpoint": "enabled", "state": "running",
                                     "private_dns": evil})
    finding = dict(make_finding(check, "instance/i-0abc123"), evidence_hash=digest)
    seed_scan(client.db, [check], [finding], evidence=[(digest, text)])

    for url in ("/scans/1/checks/ec2_instance_imdsv2_enabled", "/scans/1/results"):
        page = client.get(url).text
        assert "<summary>Evidence</summary>" in page, url
        assert "Evidence wasn't saved" not in page, url
        # The fields the check reads, the safe setting, and a read-only command with the real ID.
        assert "http_tokens" in page and "&#34;optional&#34;" in page, url
        assert "Expected:</span> EC2 instance has IMDSv2 enabled and required" in page, url
        assert "aws ec2 describe-instances --instance-ids i-0abc123 --region us-east-1" in page, url
        # The full configuration is there too, HTML-escaped like all AWS data.
        assert "Full configuration as Prowler read it" in page, url
        assert evil not in page and "&lt;img src=x" in page, url


def test_results_without_saved_evidence_say_so(make_client):
    client = make_client()
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    seed_scan(client.db, [check], [make_finding(check, "bucket-a")])  # like a scan from an older version
    page = client.get("/scans/1/checks/s3_bucket_public_access").text
    assert "Evidence wasn't saved for this scan" in page
    assert "<summary>Evidence</summary>" not in page


def test_results_about_something_missing_explain_it(make_client):
    client = make_client()
    check = make_check("cloudtrail_multi_region_enabled", "Region has at least one CloudTrail trail logging",
                       "cloudtrail", "high")
    finding = dict(make_finding(check, "trail", region="eu-west-1"), evidence_hash="")  # Prowler had no configuration
    seed_scan(client.db, [check], [finding])
    page = client.get("/scans/1/checks/cloudtrail_multi_region_enabled").text
    assert "Prowler had no resource configuration for this result" in page
    assert "aws cloudtrail describe-trails --region eu-west-1" in page
    assert "Full configuration as Prowler read it" not in page
