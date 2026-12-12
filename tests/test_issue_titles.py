"""The problem headings in awsscan/data/issue_titles.csv.

If Prowler is upgraded and these tests fail, they list exactly which checks are
new, removed or renamed, so their headings can be written or reviewed.
"""

import csv
import functools

from prowler.lib.check.models import CheckMetadata

from awsscan import issue_titles
from awsscan.issue_titles import DATA_FILE, FIELDS, MAX_LENGTH, numbers_missing, title_case


@functools.lru_cache(maxsize=1)
def rows():
    with DATA_FILE.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        assert tuple(reader.fieldnames) == FIELDS
        return list(reader)


@functools.lru_cache(maxsize=1)
def prowler_checks():
    return CheckMetadata.get_bulk("aws")


def test_every_prowler_check_has_exactly_one_heading():
    ids = [row["check_id"] for row in rows()]
    assert len(ids) == len(set(ids)), "a check_id appears more than once"
    current = set(prowler_checks())
    missing = sorted(current - set(ids))
    removed = sorted(set(ids) - current)
    assert not missing, f"Write headings for these Prowler checks: {missing}"
    assert not removed, f"These checks no longer exist in Prowler; remove their rows: {removed}"


def test_csv_matches_the_installed_prowler_version():
    bulk = prowler_checks()
    renamed = [row["check_id"] for row in rows() if row["prowler_title"] != bulk[row["check_id"]].CheckTitle]
    assert not renamed, f"Prowler changed these check titles. Review their headings, then update prowler_title: {renamed}"
    stale = [row["check_id"] for row in rows()
             if (row["severity"], row["service"]) != (bulk[row["check_id"]].Severity, bulk[row["check_id"]].ServiceName)]
    assert not stale, f"Severity or service changed in Prowler for: {stale}"


def test_headings_follow_the_style_rules():
    for row in rows():
        heading = row["issue_title"]
        assert heading, row["check_id"]
        assert heading == title_case(heading), f"not in Title Case: {heading}"
        assert not heading.lower().startswith("failed"), heading
        assert len(heading) <= MAX_LENGTH, f"longer than {MAX_LENGTH} characters: {heading}"
        assert heading.isascii(), f"use plain ASCII characters (no smart quotes): {heading}"
        assert heading != row["prowler_title"], f"heading repeats the Prowler title: {heading}"


def test_headings_keep_ports_days_and_versions_from_the_prowler_title():
    lost = {row["check_id"]: numbers_missing(row["prowler_title"], row["issue_title"]) for row in rows()}
    assert not {k: v for k, v in lost.items() if v}


def test_headings_are_unique():
    seen = {}
    for row in rows():
        key = row["issue_title"].lower()
        assert key not in seen, f"{seen.get(key)} and {row['check_id']} share the heading '{row['issue_title']}'"
        seen[key] = row["check_id"]


def test_lookup_and_fallback():
    assert issue_titles.issue_title("ec2_ebs_public_snapshot", "ignored") == "EBS Snapshot Is Publicly Shared"
    assert (issue_titles.issue_title("cloudtrail_multi_region_enabled", "ignored")
            == "CloudTrail Logging Is Not Enabled Across All AWS Regions")
    # A check without a heading (for example, new after a Prowler upgrade) still gets a clear title.
    assert issue_titles.issue_title("not_a_real_check", "Bucket is private") == "Failed: Bucket is private"


def test_search_finds_checks_by_heading():
    assert "ec2_ebs_public_snapshot" in issue_titles.check_ids_matching("publicly shared")
    assert issue_titles.check_ids_matching("   ") == []


def test_title_case_rules():
    assert title_case("security group allows SSH (port 22) from the internet") == \
        "Security Group Allows SSH (Port 22) From the Internet"
    assert title_case("point-in-time recovery is off") == "Point-in-Time Recovery Is Off"
    assert title_case("Policy Allows iam:PassRole And The Rest") == "Policy Allows iam:PassRole and the Rest"
    assert title_case("IAM User Can Sign In to the Console") == "IAM User Can Sign In to the Console"


def test_numbers_check_ignores_network_ranges():
    assert numbers_missing("does not allow 0.0.0.0/0 or ::/0 to TCP port 22", "Allows SSH (Port 22)") == []
    assert numbers_missing("keys older than 90 days", "Keys Are Old") == ["90"]
