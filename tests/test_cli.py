import shutil
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from typer.testing import CliRunner

import src.api.reports_store as reports_store
import src.persistence as persistence
import src.safety.allowlist as allowlist
from src.cli.main import app

FIXTURE = Path(__file__).parent / "fixtures" / "allowlist.yaml"
TEST_PORT = 8199
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"

runner = CliRunner()


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("cli-server")
    scratch_allowlist = tmp_path / "allowlist.yaml"
    shutil.copy(FIXTURE, scratch_allowlist)

    # module-scoped fixture, so monkeypatch (function-scoped) doesn't fit -
    # save + restore manually instead, to avoid leaking state into other test modules
    original_allowlist_path = allowlist.DEFAULT_ALLOWLIST_PATH
    original_reports_path = reports_store.DEFAULT_DB_PATH
    original_checkpoint_path = persistence.DEFAULT_DB_PATH

    allowlist.DEFAULT_ALLOWLIST_PATH = scratch_allowlist
    reports_store.DEFAULT_DB_PATH = tmp_path / "reports.sqlite"
    persistence.DEFAULT_DB_PATH = tmp_path / "checkpoints.sqlite"

    from src.api.main import app as api_app

    config = uvicorn.Config(api_app, host="127.0.0.1", port=TEST_PORT, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    for _ in range(50):
        try:
            httpx.get(f"{BASE_URL}/health", timeout=0.5)
            break
        except httpx.ConnectError:
            time.sleep(0.1)

    yield BASE_URL

    server.should_exit = True
    allowlist.DEFAULT_ALLOWLIST_PATH = original_allowlist_path
    reports_store.DEFAULT_DB_PATH = original_reports_path
    persistence.DEFAULT_DB_PATH = original_checkpoint_path


def test_cli_help_works():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "scan" in result.output
    assert "reports" in result.output
    assert "allowlist" in result.output


def test_cli_connect_error_is_friendly(live_server):
    result = runner.invoke(app, ["scan", "127.0.0.1", "--api-url", "http://127.0.0.1:1"])
    assert result.exit_code == 2
    assert "Is the server running?" in result.output


def test_cli_allowlist_add_list_remove(live_server):
    add_result = runner.invoke(app, ["allowlist", "add", "cli-test.example.com", "--api-url", live_server])
    assert add_result.exit_code == 0
    assert "Added" in add_result.output

    list_result = runner.invoke(app, ["allowlist", "list", "--api-url", live_server])
    assert list_result.exit_code == 0
    assert "cli-test.example.com" in list_result.output

    remove_result = runner.invoke(app, ["allowlist", "remove", "cli-test.example.com", "--api-url", live_server])
    assert remove_result.exit_code == 0
    assert "Removed" in remove_result.output

    remove_again = runner.invoke(app, ["allowlist", "remove", "cli-test.example.com", "--api-url", live_server])
    assert remove_again.exit_code == 1
    assert "isn't in the allowlist" in remove_again.output


def test_cli_scan_and_reports_end_to_end(live_server):
    runner.invoke(app, ["allowlist", "add", "127.0.0.1", "--api-url", live_server])

    scan_result = runner.invoke(app, ["scan", "127.0.0.1", "--api-url", live_server])
    assert "Researcher - recon" in scan_result.output
    assert "Scan complete: 127.0.0.1" in scan_result.output
    # exit code is 0 (no high/critical findings) or 1 (found something serious) - both valid real outcomes
    assert scan_result.exit_code in (0, 1)

    reports_result = runner.invoke(app, ["reports", "list", "--api-url", live_server])
    assert reports_result.exit_code == 0
    assert "127.0.0.1" in reports_result.output

    show_result = runner.invoke(app, ["reports", "show", "1", "--api-url", live_server])
    assert show_result.exit_code == 0
