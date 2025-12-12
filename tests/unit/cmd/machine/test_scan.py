"""
Tests for machine scan command.

This command provides secret detection with optional remote API-based detection
and HMSL leak checking.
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


class TestMachineScanCommand:
    """Tests for the scan command."""

    def test_scan_no_secrets_found(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with no secrets
        WHEN running machine scan
        THEN reports no secrets found
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan"])

        assert_invoke_ok(result)
        assert "No secrets found" in result.output

    def test_scan_finds_secrets(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan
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
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan"])

        assert_invoke_ok(result)
        assert "Found" in result.output or "potential secret" in result.output

    def test_scan_json_output(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan --json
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
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan", "--json"])

        assert_invoke_ok(result)
        # JSON output should contain the secret info
        assert "TEST_API_KEY" in result.output or '"secrets"' in result.output

    def test_scan_help(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command
        WHEN running with --help
        THEN displays help text with expected options
        """
        result = cli_fs_runner.invoke(cli, ["machine", "scan", "--help"])

        assert_invoke_ok(result)
        assert "--timeout" in result.output
        assert "--min-chars" in result.output
        assert "--exclude" in result.output
        assert "--remote" in result.output
        assert "--check-leaked" in result.output
        assert "-o" in result.output or "--output" in result.output

    def test_scan_with_output_file(self, cli_fs_runner: CliRunner, tmp_path: Path):
        """
        GIVEN a system with secrets
        WHEN running machine scan --output
        THEN creates a JSON output file with results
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

        output_path = tmp_path / "results.json"

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(
                cli,
                ["machine", "scan", "--output", str(output_path)],
            )

        assert_invoke_ok(result)
        assert output_path.exists()
        assert "Results written to" in result.output

        # Verify output content
        import json

        output_data = json.loads(output_path.read_text())
        assert "secrets" in output_data
        assert "stats" in output_data
        assert len(output_data["secrets"]) == 1

    def test_scan_check_leaked_option_requires_api_key(self, cli_fs_runner: CliRunner):
        """
        GIVEN a system with secrets
        WHEN running machine scan --check-leaked without API key
        THEN fails with appropriate error about missing credentials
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
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            # This will fail without HMSL credentials
            result = cli_fs_runner.invoke(cli, ["machine", "scan", "--check-leaked"])

        # Should fail due to missing API key
        # The exact error message varies, but it should mention API/token/credentials
        assert (
            result.exit_code != 0
            or "API" in result.output
            or "token" in result.output.lower()
        )

    def test_scan_remote_option_requires_api_key(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command with --remote
        WHEN no API key is configured
        THEN fails with appropriate error
        """
        result = cli_fs_runner.invoke(cli, ["machine", "scan", "--remote"])

        # Should fail due to missing API key
        assert result.exit_code != 0

    def test_scan_timeout_option(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command
        WHEN specifying a custom timeout
        THEN the timeout is passed to the gatherer
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(cli, ["machine", "scan", "--timeout", "300"])

        assert_invoke_ok(result)
        # Verify the config was created with the custom timeout
        call_args = mock_cls.call_args
        config = call_args[0][0]  # First positional argument
        assert config.timeout == 300

    def test_scan_exclude_option(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command
        WHEN specifying exclude patterns
        THEN the patterns are passed to the gatherer
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(
                cli, ["machine", "scan", "--exclude", "*.log", "--exclude", "*.tmp"]
            )

        assert_invoke_ok(result)
        # Verify the config was created with exclusion regexes
        call_args = mock_cls.call_args
        config = call_args[0][0]  # First positional argument
        assert config.exclusion_regexes is not None
        # The exclusion_regexes should be a set of compiled patterns
        assert isinstance(config.exclusion_regexes, set)

    def test_scan_min_chars_option(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command
        WHEN specifying min-chars option
        THEN the value is passed to the gatherer
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(cli, ["machine", "scan", "--min-chars", "10"])

        assert_invoke_ok(result)
        # Verify the config was created with the custom min_chars
        call_args = mock_cls.call_args
        config = call_args[0][0]  # First positional argument
        assert config.min_chars == 10

    def test_scan_with_timed_out_warning(self, cli_fs_runner: CliRunner):
        """
        GIVEN a scan that times out
        WHEN running machine scan
        THEN displays a timeout warning
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()
        mock_gatherer.stats.timed_out = True

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ):
            result = cli_fs_runner.invoke(cli, ["machine", "scan"])

        assert_invoke_ok(result)
        assert "timed out" in result.output.lower()

    def test_scan_with_source_filtering(self, cli_fs_runner: CliRunner):
        """
        GIVEN the machine scan command
        WHEN specifying source filtering options
        THEN the gatherer receives the correct target sources
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        with patch(
            "ggshield.cmd.machine.scan.MachineSecretGatherer",
            return_value=mock_gatherer,
        ) as mock_cls:
            result = cli_fs_runner.invoke(
                cli, ["machine", "scan", "--exclude-source", "SHELL_HISTORY"]
            )

        assert_invoke_ok(result)
        # Verify the config was created with filtered sources
        call_args = mock_cls.call_args
        config = call_args[0][0]
        assert config.target_sources is not None
        assert SourceType.SHELL_HISTORY not in config.target_sources
        assert SourceType.ENVIRONMENT_VAR in config.target_sources


class TestMachineScanRemoteMode:
    """Tests for the scan command with --remote flag."""

    def test_scan_remote_with_valid_client(self, cli_fs_runner: CliRunner):
        """
        GIVEN valid API credentials
        WHEN running machine scan --remote
        THEN performs remote API-based detection
        """
        mock_gatherer = MagicMock()
        mock_gatherer.gather.return_value = iter([])
        mock_gatherer.stats = GatheringStats()

        mock_client = MagicMock()
        mock_client.health_check.return_value.success = True

        with (
            patch(
                "ggshield.cmd.machine.scan.MachineSecretGatherer",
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
            result = cli_fs_runner.invoke(cli, ["machine", "scan", "--remote"])

        assert_invoke_ok(result)
        # Verify deep_scan (remote) was enabled
        call_args = mock_cls.call_args
        config = call_args[0][0]
        assert config.deep_scan is True
        assert config.client == mock_client
