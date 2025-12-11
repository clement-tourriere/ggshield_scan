"""
Shell history secret source.

Scans shell history files for secrets that may have been accidentally
entered in command lines (e.g., API keys passed as arguments).

Locations checked:
- ~/.bash_history (Bash)
- ~/.zsh_history (Zsh)
- ~/.sh_history (sh)
- ~/.history (generic)
- ~/.local/share/fish/fish_history (Fish shell)
- ~/.config/fish/fish_history (Fish alternative)
- ~/.ksh_history (Ksh)
- ~/.tcsh_history (Tcsh)
- %APPDATA%/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt (PowerShell)
- %APPDATA%/Python/Python*/history (Python REPL)
- ~/.python_history (Python REPL)
- ~/.node_repl_history (Node.js REPL)
- ~/.sqlite_history (SQLite)
- ~/.mysql_history (MySQL)
- ~/.psql_history (PostgreSQL)
- ~/.rediscli_history (Redis)
- ~/.mongosh_history (MongoDB)
- ~/.irb_history (Ruby IRB)
"""

import os
import re
from pathlib import Path
from typing import Iterator, Optional

from ggshield.verticals.machine.sources import (
    GatheredSecret,
    SecretMetadata,
    SourceType,
)
from ggshield.verticals.machine.sources.base import SecretSource
from ggshield.verticals.machine.sources.platform_paths import get_appdata, is_windows


class ShellHistorySource(SecretSource):
    """Collects potential secrets from shell history files."""

    # Maximum file size to scan (10MB - history files can be large)
    MAX_FILE_SIZE = 10 * 1024 * 1024

    # Maximum number of lines to scan per file
    MAX_LINES = 100000

    # Pattern to match potential secrets in command lines
    SECRET_PATTERNS = [
        # === Environment variable exports ===
        # export API_KEY=xxx, export TOKEN="xxx"
        re.compile(
            r"(?:^|[\s;|&])(?:export\s+|set\s+|setx\s+)?("
            r"[A-Z_]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE[_-]?KEY)"
            r")[=\s]+['\"]?([a-zA-Z0-9_\-./+=]{16,})['\"]?",
            re.IGNORECASE,
        ),
        # AWS_SECRET_ACCESS_KEY=xxx (specific AWS pattern)
        re.compile(
            r"AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-./+=]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # GITHUB_TOKEN, GH_TOKEN, GITLAB_TOKEN patterns
        re.compile(
            r"(?:GITHUB|GH|GITLAB|GL|BITBUCKET|BB)[_-]?(?:TOKEN|PAT|ACCESS_TOKEN)[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # === Command line arguments ===
        # --password=xxx, -p xxx, --token xxx
        re.compile(
            r"(?:--?(?:password|passwd|pwd|token|api[_-]?key|secret|auth[_-]?token|"
            r"access[_-]?token|private[_-]?key|client[_-]?secret|bearer))"
            r"[=\s]+['\"]?([a-zA-Z0-9_\-./+=@#$%^&*]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # === curl/wget with authentication ===
        # curl -u user:password
        re.compile(
            r"curl\s+.*(?:-u|--user)\s+['\"]?[^:'\"\s]+:([a-zA-Z0-9_\-./+=@#$%^&*]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # curl -H "Authorization: Bearer xxx"
        re.compile(
            r"-H\s+['\"]?(?:Authorization|X-Api-Key|X-Auth-Token)[:\s]+(?:Bearer\s+|Basic\s+|Token\s+)?"
            r"([a-zA-Z0-9_\-./+=]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # wget --password=xxx
        re.compile(
            r"wget\s+.*--(?:password|http-password|ftp-password)[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-./+=@#$%^&*]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # === Database connections ===
        # mysql -p'password' or mysql -ppassword
        re.compile(
            r"mysql\s+.*-p['\"]?([a-zA-Z0-9_\-./+=@#$%^&*]{6,})['\"]?(?:\s|$)",
            re.IGNORECASE,
        ),
        # PGPASSWORD=xxx psql
        re.compile(
            r"PGPASSWORD[=\s]+['\"]?([a-zA-Z0-9_\-./+=@#$%^&*]{6,})['\"]?",
            re.IGNORECASE,
        ),
        # mysql/psql/mongo connection strings with password
        re.compile(
            r"(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis)://[^:]+:([^@\s'\"]+)@",
            re.IGNORECASE,
        ),
        # redis-cli -a password
        re.compile(
            r"redis-cli\s+.*-a\s+['\"]?([a-zA-Z0-9_\-./+=@#$%^&*]{6,})['\"]?",
            re.IGNORECASE,
        ),
        # === Cloud CLI tools ===
        # aws configure set aws_secret_access_key xxx
        re.compile(
            r"aws\s+configure\s+set\s+(?:aws_secret_access_key|aws_session_token)\s+"
            r"['\"]?([a-zA-Z0-9_\-./+=]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # gcloud auth activate-service-account --key-file with inline JSON
        re.compile(
            r'"private_key":\s*"(-----BEGIN[^"]+-----)"',
            re.IGNORECASE,
        ),
        # az login with service principal secret
        re.compile(
            r"az\s+login\s+.*--(?:password|client-secret)\s+['\"]?([a-zA-Z0-9_\-./+=]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # === Docker/Container ===
        # docker login -p password
        re.compile(
            r"docker\s+login\s+.*-p\s+['\"]?([a-zA-Z0-9_\-./+=]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # docker run -e SECRET=xxx
        re.compile(
            r"docker\s+.*-e\s+['\"]?[A-Z_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|AUTH)[=\s]+"
            r"([a-zA-Z0-9_\-./+=]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # === Git operations ===
        # git clone https://user:token@github.com
        re.compile(
            r"git\s+(?:clone|remote\s+add|push|pull|fetch)\s+.*https?://[^:]+:([^@\s'\"]+)@",
            re.IGNORECASE,
        ),
        # === SSH/SCP with embedded passwords (sshpass) ===
        re.compile(
            r"sshpass\s+-p\s*['\"]?([a-zA-Z0-9_\-./+=@#$%^&*]{6,})['\"]?",
            re.IGNORECASE,
        ),
        # === Terraform/Ansible ===
        # TF_VAR_xxx with secrets
        re.compile(
            r"TF_VAR_[a-zA-Z_]*(?:secret|token|password|key)[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-./+=]{8,})['\"]?",
            re.IGNORECASE,
        ),
        # ansible-vault with inline password
        re.compile(
            r"ansible[_-](?:vault|playbook)\s+.*--vault-password[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-./+=@#$%^&*]{6,})['\"]?",
            re.IGNORECASE,
        ),
        # === npm/yarn ===
        # npm set //registry.npmjs.org/:_authToken xxx
        re.compile(
            r"npm\s+(?:set|config\s+set)\s+.*:_authToken\s+['\"]?([a-zA-Z0-9_\-./+=]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # === Kubernetes ===
        # kubectl create secret with literal values
        re.compile(
            r"kubectl\s+create\s+secret\s+.*--from-literal[=\s]+[^=]+=([a-zA-Z0-9_\-./+=]{8,})",
            re.IGNORECASE,
        ),
        # === JWT tokens (often leaked in history) ===
        re.compile(
            r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
            re.IGNORECASE,
        ),
        # === Common API patterns ===
        # sk-xxx (OpenAI), ghp_xxx (GitHub PAT), etc.
        re.compile(
            r"(?:^|[=\s'\"])("
            r"sk-[a-zA-Z0-9]{20,}|"  # OpenAI
            r"ghp_[a-zA-Z0-9]{36}|"  # GitHub PAT
            r"gho_[a-zA-Z0-9]{36}|"  # GitHub OAuth
            r"github_pat_[a-zA-Z0-9_]{22,}|"  # GitHub fine-grained PAT
            r"glpat-[a-zA-Z0-9\-_]{20,}|"  # GitLab PAT
            r"xox[baprs]-[a-zA-Z0-9\-]{10,}|"  # Slack tokens
            r"sq0[a-z]{3}-[a-zA-Z0-9\-_]{22,}|"  # Square
            r"AKIA[A-Z0-9]{16}|"  # AWS Access Key ID
            r"sk_live_[a-zA-Z0-9]{24,}|"  # Stripe
            r"rk_live_[a-zA-Z0-9]{24,}|"  # Stripe restricted
            r"pk_live_[a-zA-Z0-9]{24,}"  # Stripe publishable
            r")(?:['\"\s]|$)",
            re.IGNORECASE,
        ),
        # === Heroku/Railway/Vercel/Netlify CLI ===
        re.compile(
            r"(?:heroku|railway|vercel|netlify)\s+.*(?:--token|--api-key)[=\s]+['\"]?"
            r"([a-zA-Z0-9_\-./+=]{20,})['\"]?",
            re.IGNORECASE,
        ),
        # === HTTP Basic Auth in URLs ===
        re.compile(
            r"https?://[^:]+:([^@\s'\"]+)@[a-zA-Z0-9\-._]+",
            re.IGNORECASE,
        ),
    ]

    # Patterns to skip (common false positives)
    SKIP_PATTERNS = [
        re.compile(r"^\$\{.*\}$"),  # Shell variable references ${VAR}
        re.compile(r"^\$[A-Z_]+$"),  # Shell variables $VAR
        re.compile(r"^<.*>$"),  # Placeholder values <PASSWORD>
        re.compile(r"^[xX*]+$"),  # Masked values xxxx, ****
        re.compile(r"^\.+$"),  # Just dots
        re.compile(
            r"^(your|my|the|example|sample|test|dummy|fake|placeholder)[_-]?",
            re.IGNORECASE,
        ),
        re.compile(
            r"^(password|secret|token|key|credential)s?$", re.IGNORECASE
        ),  # Literal names
        re.compile(
            r"^[a-zA-Z_][a-zA-Z0-9_]*$"
        ),  # Simple identifiers without special chars
        re.compile(r"^/[a-zA-Z0-9/_-]+$"),  # File paths
        re.compile(r"^~/.+$"),  # Home directory paths
        re.compile(r"^\d+$"),  # Pure numbers
        re.compile(
            r"^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", re.IGNORECASE
        ),  # UUIDs (not secrets)
        re.compile(
            r"^(true|false|null|none|undefined)$", re.IGNORECASE
        ),  # Boolean/null values
        re.compile(
            r"^https?://", re.IGNORECASE
        ),  # Full URLs (password already extracted)
        re.compile(
            r"^-+BEGIN", re.IGNORECASE
        ),  # PEM headers (will be caught separately)
    ]

    # Values that are definitely not secrets
    SKIP_VALUES = frozenset(
        [
            "password",
            "secret",
            "token",
            "key",
            "credential",
            "auth",
            "your_password",
            "your_token",
            "your_secret",
            "your_key",
            "my_password",
            "my_token",
            "my_secret",
            "my_key",
            "changeme",
            "changeit",
            "admin",
            "root",
            "user",
            "guest",
            "xxxxxxxx",
            "********",
            "--------",
            "........",
            "undefined",
            "null",
            "none",
            "empty",
            "blank",
            "example",
            "sample",
            "test",
            "demo",
            "dummy",
            "fake",
        ]
    )

    def __init__(self, home_dir: Optional[Path] = None):
        """
        Initialize shell history source.

        Args:
            home_dir: Home directory to search in. Defaults to user's home.
        """
        self._home_dir = home_dir or Path.home()

    @property
    def source_type(self) -> SourceType:
        return SourceType.SHELL_HISTORY

    def _get_history_files(self) -> list[Path]:
        """Get all shell history file paths to check."""
        paths = [
            # Unix shells
            self._home_dir / ".bash_history",
            self._home_dir / ".zsh_history",
            self._home_dir / ".sh_history",
            self._home_dir / ".history",
            self._home_dir / ".ksh_history",
            self._home_dir / ".tcsh_history",
            # Fish shell
            self._home_dir / ".local" / "share" / "fish" / "fish_history",
            self._home_dir / ".config" / "fish" / "fish_history",
            # Database clients
            self._home_dir / ".mysql_history",
            self._home_dir / ".psql_history",
            self._home_dir / ".sqlite_history",
            self._home_dir / ".rediscli_history",
            self._home_dir / ".mongosh_history",
            self._home_dir / ".mongo_history",  # Old MongoDB shell
            # Programming language REPLs
            self._home_dir / ".python_history",
            self._home_dir / ".node_repl_history",
            self._home_dir / ".irb_history",  # Ruby
            self._home_dir / ".pry_history",  # Ruby Pry
            self._home_dir / ".scala_history",
            self._home_dir / ".ghci_history",  # Haskell GHCi
            # Misc
            self._home_dir / ".lesshst",  # less pager (can contain searches)
            self._home_dir / ".wget-hsts",  # wget (URLs with credentials)
        ]

        # Windows PowerShell history
        if is_windows():
            appdata = get_appdata()
            if appdata:
                # PowerShell history
                ps_history = (
                    appdata
                    / "Microsoft"
                    / "Windows"
                    / "PowerShell"
                    / "PSReadLine"
                    / "ConsoleHost_history.txt"
                )
                paths.append(ps_history)

                # Python history on Windows
                python_dirs = list((appdata / "Python").glob("Python*"))
                for python_dir in python_dirs:
                    paths.append(python_dir / "history")

        # XDG data home for some shells
        xdg_data = os.environ.get("XDG_DATA_HOME")
        if xdg_data:
            xdg_data_path = Path(xdg_data)
            paths.append(xdg_data_path / "fish" / "fish_history")

        return paths

    def _is_likely_false_positive(self, value: str) -> bool:
        """Check if the value is likely a false positive."""
        # Check exact matches first
        if value.lower() in self.SKIP_VALUES:
            return True

        # Check patterns
        for pattern in self.SKIP_PATTERNS:
            if pattern.match(value):
                return True

        # Additional heuristics
        # Too short
        if len(value) < 8:
            return True

        # Mostly repeated characters
        if len(set(value)) < 4:
            return True

        # Looks like a path
        if value.startswith("/") and "/" in value[1:]:
            return True

        return False

    def _extract_secrets_from_line(
        self, line: str, history_path: Path, line_number: int
    ) -> Iterator[GatheredSecret]:
        """Extract potential secrets from a history line."""
        seen_values: set[str] = set()

        for pattern in self.SECRET_PATTERNS:
            for match in pattern.finditer(line):
                # Get the captured group (secret value)
                # Some patterns have multiple groups, find the right one
                groups = match.groups()
                for value in groups:
                    if not value:
                        continue

                    value = value.strip().strip("'\"")

                    if not value or value in seen_values:
                        continue

                    if self._is_likely_false_positive(value):
                        continue

                    seen_values.add(value)

                    # Determine secret name from pattern or context
                    secret_name = self._get_secret_name(line, value, line_number)

                    yield GatheredSecret(
                        value=value,
                        metadata=SecretMetadata(
                            source_type=self.source_type,
                            source_path=str(history_path),
                            secret_name=secret_name,
                        ),
                    )

    def _get_secret_name(self, line: str, value: str, line_number: int) -> str:
        """Determine a descriptive name for the secret based on context."""
        line_lower = line.lower()

        # Check for specific patterns
        if "aws_secret" in line_lower:
            return "aws_secret_access_key"
        if "aws_session" in line_lower:
            return "aws_session_token"
        if value.startswith("ghp_") or value.startswith("github_pat_"):
            return "github_pat"
        if value.startswith("gho_"):
            return "github_oauth_token"
        if value.startswith("glpat-"):
            return "gitlab_pat"
        if value.startswith("sk-"):
            return "openai_api_key"
        if value.startswith("xox"):
            return "slack_token"
        if value.startswith("sk_live_") or value.startswith("rk_live_"):
            return "stripe_key"
        if value.startswith("AKIA"):
            return "aws_access_key_id"
        if "pgpassword" in line_lower:
            return "postgres_password"
        if "mysql" in line_lower and "-p" in line_lower:
            return "mysql_password"
        if "redis" in line_lower:
            return "redis_password"
        if "mongo" in line_lower:
            return "mongodb_password"
        if "docker login" in line_lower:
            return "docker_password"
        if "curl" in line_lower and (
            "authorization" in line_lower or "-u" in line_lower
        ):
            return "http_auth"
        if "git" in line_lower and ("clone" in line_lower or "remote" in line_lower):
            return "git_credential"
        if "npm" in line_lower and "authtoken" in line_lower:
            return "npm_token"
        if "kubectl" in line_lower:
            return "kubernetes_secret"
        if value.startswith("eyJ"):
            return "jwt_token"

        # Generic fallback
        return f"line_{line_number}"

    def gather(self) -> Iterator[GatheredSecret]:
        """
        Yield potential secrets from shell history files.

        Scans history files for commands that may contain exposed secrets
        such as API keys passed as arguments or environment variables.
        """
        for history_path in self._get_history_files():
            if not history_path.exists() or not history_path.is_file():
                continue

            # Check file size
            try:
                stat = history_path.stat()
                if stat.st_size > self.MAX_FILE_SIZE:
                    continue
            except (OSError, PermissionError):
                continue

            try:
                content = history_path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, PermissionError):
                continue

            lines = content.splitlines()
            for i, line in enumerate(lines[: self.MAX_LINES], start=1):
                # Skip empty lines and comments
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                # Handle zsh extended history format: : timestamp:0;command
                if line.startswith(": ") and ";" in line:
                    line = line.split(";", 1)[-1]

                yield from self._extract_secrets_from_line(line, history_path, i)
