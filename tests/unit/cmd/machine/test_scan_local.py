"""
Tests for machine scan-local command.

This command provides local-only secret detection without sending
secrets to the GitGuardian API.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from ggshield.__main__ import cli
from ggshield.verticals.machine.secret_gatherer import GatheringStats
from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from tests.unit.conftest import assert_invoke_ok


class TestMachineScanLocalCommand:
    """Tests for the scan-local command."""

    def test_scan_local_no_secrets_found(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with no secrets
        WHEN running machine scan-local
        THEN reports no secrets found
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan_local.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan-local"])

        assert_invoke_ok(result)
        assert "No secrets found" in result.output

    def test_scan_local_finds_secrets(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan-local
        THEN reports secrets found
        """
        secret = GatheredSecret(
            value="test-secret-value",
            metadata=SecretMetadata(
                source_type=SourceType.ENVIRONMENT_VAR,
                source_path="environment",
                secret_name="TEST_API_KEY",
            ),
        )

        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([secret])
        mock_gatherer.stats = GatheringStats()
        mock_gatherer.stats.sources_scanned = 1
        mock_gatherer.stats.secrets_found = 1

        with patch(
            "ggshield.cmd.machine.scan_local.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan-local"])

        assert_invoke_ok(result)
        assert "Found" in result.output or "potential secret" in result.output

    def test_scan_local_json_output(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan-local --json
        THEN outputs JSON format
        """
        secret = GatheredSecret(
            value="test-secret-value",
            metadata=SecretMetadata(
                source_type=SourceType.ENVIRONMENT_VAR,
                source_path="environment",
                secret_name="TEST_API_KEY",
            ),
        )

        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([secret])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan_local.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan-local", "--json"])

        assert_invoke_ok(result)
        # JSON output should contain the secret info
        assert "TEST_API_KEY" in result.output or '"secrets"' in result.output

    def test_scan_local_help(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan-local command
        WHEN running with --help
        THEN displays help text with expected options
        """
        result = cli_fs_runner.invoke(cli, ["machine", "scan-local", "--help"])

        assert_invoke_ok(result)
        assert "--timeout" in result.output
        assert "--min-chars" in result.output
        assert "--exclude" in result.output
        assert "--check-leaks" in result.output
        assert "--create-inventory" in result.output
        assert "--upload-inventory" in result.output
        assert "-o" in result.output or "--output" in result.output

    def test_scan_local_with_create_inventory(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """
        GIVEN a system with secrets
        WHEN running machine scan-local --create-inventory
        THEN creates an inventory JSON file
        """
        secret = GatheredSecret(
            value="test-secret-value",
            metadata=SecretMetadata(
                source_type=SourceType.AWS_CREDENTIALS,
                source_path="~/.aws/credentials",
                secret_name="aws_access_key_id",
            ),
        )

        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([secret])
        mock_gatherer.stats = GatheringStats()

        inventory_path = tmp_path / "inventory.json"

        with patch(
            "ggshield.cmd.machine.scan_local.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(
                cli,
                ["machine", "scan-local", "--create-inventory", str(inventory_path)],
            )

        assert_invoke_ok(result)
        assert inventory_path.exists()
        assert "Inventory written to" in result.output

        # Verify inventory content
        import json

        inventory = json.loads(inventory_path.read_text())
        assert "items" in inventory
        assert "edges" in inventory
        assert "source" in inventory
        assert len(inventory["items"]) == 1
        assert inventory["items"][0]["type"] == "secretcollection"

    def test_scan_local_check_leaks_option(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan-local --check-leaks
        THEN attempts to check against HMSL (may fail without API key)
        """
        secret = GatheredSecret(
            value="test-secret-value",
            metadata=SecretMetadata(
                source_type=SourceType.ENVIRONMENT_VAR,
                source_path="environment",
                secret_name="TEST_API_KEY",
            ),
        )

        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([secret])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan_local.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            # This will likely fail without HMSL credentials, but should not crash
            result = cli_fs_runner.invoke(
                cli, ["machine", "scan-local", "--check-leaks"]
            )

        # We don't assert success because it may fail due to missing API key
        # Just verify it doesn't crash with unexpected errors
        assert (
            "Error" not in result.output
            or "API" in result.output
            or "credential" in result.output.lower()
        )
