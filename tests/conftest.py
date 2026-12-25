from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from awsscan.db import Database
from awsscan.settings import Settings, isolate_aws_environment
from awsscan.web.app import create_app

BASE_URL = "http://127.0.0.1:8000"


@pytest.fixture(scope="session", autouse=True)
def isolated_aws(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Like the real CLI: ignore any AWS profiles or keys on the test machine."""
    isolate_aws_environment(tmp_path_factory.mktemp("aws-env"))


class FakeScanManager:
    """Records scan starts instead of spawning Prowler."""

    def __init__(self, db: Database):
        self.db = db
        self.started: list[dict[str, Any]] = []

    def start(self, *, keys: Any, identity: Any, regions: list[str], demo: bool, pt_mode: bool = False) -> int:
        scan_id = self.db.create_scan(account_id=identity.account_id, caller_arn=identity.arn, regions=regions,
                                      demo=demo, pt_mode=pt_mode)
        self.started.append({"keys": keys, "identity": identity, "regions": regions, "scan_id": scan_id,
                             "pt_mode": pt_mode})
        return scan_id

    def cancel(self, scan_id: int) -> bool:
        return False

    def shutdown(self) -> None:
        pass


@pytest.fixture
def make_client(tmp_path):
    clients: list[TestClient] = []

    def factory(demo: bool = False, fake_manager: bool = True) -> TestClient:
        settings = Settings(data_dir=tmp_path, demo=demo)
        manager = FakeScanManager(Database(settings.db_path)) if fake_manager else None
        app = create_app(settings, scan_manager=manager)
        client = TestClient(app, base_url=BASE_URL, follow_redirects=False)
        client.__enter__()  # runs the app's startup code
        client.manager = manager or app.state.manager
        client.db = app.state.db
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.__exit__(None, None, None)
