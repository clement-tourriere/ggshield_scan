"""
Tests for machine inventory command.

This command creates and uploads NHI (Non-Human Identity) inventory to GitGuardian.
"""

import json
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


class TestMachineInventoryCommand:
    """Tests for the inventory command."""

    def test_inventory_help(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine inventory command
        WHEN running with --help
        THEN displays help text with expected options
        """
        result = cli_fs_runner.invoke(cli, ["machine", "inventory", "--help"])

        assert_invoke_ok(result)
        assert "--timeout" in result.output
        assert "--min-chars" in result.output
        assert "--exclude" in result.output
        assert "--remote" in result.output
        assert "-o" in result.output or "--output" in result.output
        assert "--upload" in result.output

    def test_inventory_output_with_no_secrets(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """
        GIVEN a system with no secrets
        WHEN running machine inventory -o
        THEN reports no secrets found
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        inventory_path = tmp_path / "inventory.json"

        with patch(
            "ggshield.cmd.machine.inventory.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(
                cli, ["machine", "inventory", "-o", str(inventory_path)]
            )

        assert_invoke_ok(result)
        assert "No secrets found" in result.output
        # File should not be created when no secrets
        assert not inventory_path.exists()

    def test_inventory_output_with_secrets(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """
        GIVEN a system with secrets
        WHEN running machine inventory -o FILE
        THEN creates an inventory JSON file locally without uploading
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
            "ggshield.cmd.machine.inventory.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(
                cli,
                ["machine", "inventory", "-o", str(inventory_path)],
            )

        assert_invoke_ok(result)
        assert inventory_path.exists()
        assert "Inventory written to" in result.output
        # Should NOT upload (default when -o is specified)
        assert "uploaded" not in result.output.lower()

        # Verify inventory content (GIM format)
        inventory = json.loads(inventory_path.read_text())
        assert "outputs" in inventory
        assert "collected_on" in inventory
        assert "schema_version" in inventory
        assert "agent_version" in inventory
        assert len(inventory["outputs"]) == 1
        output = inventory["outputs"][0]
        assert "items" in output
        assert "edges" in output
        assert "source" in output
        assert len(output["items"]) == 1
        assert output["items"][0]["type"] == "secret_collection"

    def test_inventory_upload_requires_api_key(self, cli_fs_runner: CliRunner):
        """
        GIVEN the inventory command (default uploads)
        WHEN no API key is configured
        THEN fails with appropriate error
        """
        from ggshield.core.errors import APIKeyCheckError

        with patch(
            "ggshield.core.client.create_client_from_config",
            side_effect=APIKeyCheckError("test-instance", "No API key found"),
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "inventory"])

        # Should fail due to missing API key
        assert result.exit_code != 0

    def test_inventory_output_and_upload(
        self, cli_fs_runner: CliRunner, tmp_path: Path
    ):
        """
        GIVEN valid API credentials and secrets
        WHEN running machine inventory -o FILE --upload
        THEN creates file and uploads to GitGuardian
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

        mock_client = MagicMock()
        mock_upload_response = {"id": "test-inventory-id", "status": "created"}

        inventory_path = tmp_path / "inventory.json"

        with (
            patch(
                "ggshield.cmd.machine.inventory.MachineSecretGatherer",
                return_value=mock_gatherer,
            ),
            patch(
                "ggshield.core.client.create_client_from_config",
                return_value=mock_client,
            ),
            patch(
                "ggshield.core.client.check_client_api_key",
            ),
            patch(
                "ggshield.cmd.machine.inventory.upload_inventory_to_api",
                return_value=mock_upload_response,
            ),
        ):
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "inventory",
                    "-o",
                    str(inventory_path),
                    "--upload",
                ],
            )

        assert_invoke_ok(result)
        assert inventory_path.exists()
        assert "Inventory written to" in result.output
        assert "uploaded successfully" in result.output

    def test_inventory_remote_mode(self, cli_fs_runner: CliRunner, tmp_path: Path):
        """
        GIVEN valid API credentials
        WHEN running machine inventory --remote -o FILE
        THEN uses remote API for detection
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        mock_client = MagicMock()

        inventory_path = tmp_path / "inventory.json"

        with (
            patch(
                "ggshield.cmd.machine.inventory.MachineSecretGatherer",
                return_value=mock_gatherer,
            ) as mock_cls,
            patch(
                "ggshield.core.client.create_client_from_config",
                return_value=mock_client,
            ),
            patch(
                "ggshield.core.client.check_client_api_key",
            ),
        ):
            result = cli_fs_runner.invoke(
                cli,
                ["machine", "inventory", "--remote", "-o", str(inventory_path)],
            )

        assert_invoke_ok(result)
        # Verify deep_scan (remote) was enabled
        call_args = mock_cls.call_args
        config = call_args[0][0]
        assert config.deep_scan is True

    def test_inventory_summary_display(self, cli_fs_runner: CliRunner, tmp_path: Path):
        """
        GIVEN a system with multiple secrets from different sources
        WHEN running machine inventory -o FILE
        THEN displays summary with counts by source
        """
        secrets = [
            GatheredSecret(
                value="aws-key",
                metadata=SecretMetadata(
                    source_type=SourceType.AWS_CREDENTIALS,
                    source_path="~/.aws/credentials",
                    secret_name="aws_access_key_id",
                ),
            ),
            GatheredSecret(
                value="env-secret",
                metadata=SecretMetadata(
                    source_type=SourceType.ENVIRONMENT_VAR,
                    source_path="environment",
                    secret_name="SECRET_KEY",
                ),
            ),
        ]

        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter(secrets)
        mock_gatherer.stats = GatheringStats()

        inventory_path = tmp_path / "inventory.json"

        with patch(
            "ggshield.cmd.machine.inventory.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(
                cli,
                ["machine", "inventory", "-o", str(inventory_path)],
            )

        assert_invoke_ok(result)
        assert "Found 2 secrets" in result.output
        assert "Inventory summary" in result.output
        assert "Total secrets: 2" in result.output

    def test_inventory_timeout_option(self, cli_fs_runner: CliRunner, tmp_path: Path):
        """
        GIVEN the inventory command
        WHEN specifying a custom timeout
        THEN the timeout is passed to the gatherer
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        inventory_path = tmp_path / "inventory.json"

        with patch(
            "ggshield.cmd.machine.inventory.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "inventory",
                    "-o",
                    str(inventory_path),
                    "--timeout",
                    "300",
                ],
            )

        assert_invoke_ok(result)
        # Verify the config was created with the custom timeout
        call_args = mock_cls.call_args
        config = call_args[0][0]
        assert config.timeout == 300

    def test_inventory_source_filtering(self, cli_fs_runner: CliRunner, tmp_path: Path):
        """
        GIVEN the inventory command
        WHEN specifying source filtering options
        THEN the gatherer receives the correct target sources
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        inventory_path = tmp_path / "inventory.json"

        with patch(
            "ggshield.cmd.machine.inventory.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(
                cli,
                [
                    "machine",
                    "inventory",
                    "-o",
                    str(inventory_path),
                    "--exclude-source",
                    "AWS_CREDENTIALS",
                ],
            )

        assert_invoke_ok(result)
        # Verify the config was created with filtered sources
        call_args = mock_cls.call_args
        config = call_args[0][0]
        assert config.target_sources is not None
        # Default inventory sources should be present (like GITHUB_TOKEN)
        assert SourceType.GITHUB_TOKEN in config.target_sources
        # AWS should be excluded via CLI option
        assert SourceType.AWS_CREDENTIALS not in config.target_sources
        # Dev sources are included by default in inventory
        assert SourceType.ENVIRONMENT_VAR in config.target_sources
        # Shell history is excluded by default
        assert SourceType.SHELL_HISTORY not in config.target_sources

    def test_inventory_default_uploads(self, cli_fs_runner: CliRunner):
        """
        GIVEN valid API credentials and secrets
        WHEN running machine inventory without -o
        THEN uploads to GitGuardian by default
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

        mock_client = MagicMock()
        mock_upload_response = {"id": "test-inventory-id", "status": "created"}

        with (
            patch(
                "ggshield.cmd.machine.inventory.MachineSecretGatherer",
                return_value=mock_gatherer,
            ),
            patch(
                "ggshield.core.client.create_client_from_config",
                return_value=mock_client,
            ),
            patch(
                "ggshield.core.client.check_client_api_key",
            ),
            patch(
                "ggshield.cmd.machine.inventory.upload_inventory_to_api",
                return_value=mock_upload_response,
            ),
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "inventory"])

        assert_invoke_ok(result)
        assert "uploaded successfully" in result.output
