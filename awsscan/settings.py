"""Runtime settings and process-wide AWS environment hardening."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

HOST = "127.0.0.1"  # The dashboard only ever listens on this computer.
DEFAULT_PORT = 8000
DEFAULT_DEMO_PORT = 8001

# Environment variables that could make boto3 use credentials other than the
# keys typed into the dashboard.
_AWS_CREDENTIAL_ENV_VARS = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
)


def default_data_dir() -> Path:
    """Folder for the scan database. It lives outside the code folder so
    scan results can't be committed to git by accident."""
    override = os.environ.get("AWSSCAN_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "aws-misconfig-scanner"


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    demo: bool = False
    port: int = DEFAULT_PORT

    @property
    def db_path(self) -> Path:
        # Demo scans use their own database so they never mix with real ones.
        return self.data_dir / ("demo.db" if self.demo else "scans.db")


def isolate_aws_environment(data_dir: Path) -> None:
    """Make boto3 ignore local AWS profiles and credential files.

    Scans must only use the keys typed into the dashboard, never a profile or
    environment credentials that happen to exist on the laptop. Child scan
    processes inherit these settings.
    """
    for name in _AWS_CREDENTIAL_ENV_VARS:
        os.environ.pop(name, None)
    # Point boto3 at files that never exist, so ~/.aws/config and
    # ~/.aws/credentials are not read.
    os.environ["AWS_CONFIG_FILE"] = str(data_dir / "no-aws-config")
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = str(data_dir / "no-aws-credentials")
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
