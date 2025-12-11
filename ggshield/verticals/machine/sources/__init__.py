"""
Secret source definitions and types for machine scanning.
"""

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


class SourceType(Enum):
    """Types of secret sources on the machine."""

    ENVIRONMENT_VAR = auto()
    GITHUB_TOKEN = auto()
    NPMRC = auto()
    ENV_FILE = auto()
    PRIVATE_KEY = auto()
    # Cloud providers
    AWS_CREDENTIALS = auto()
    KUBERNETES_CONFIG = auto()
    # Container registries
    DOCKER_CONFIG = auto()
    # Package registries
    PYPIRC = auto()
    CARGO_CREDENTIALS = auto()
    GEM_CREDENTIALS = auto()
    # Other credential files
    VAULT_TOKEN = auto()
    NETRC = auto()
    GIT_CREDENTIALS = auto()
    # Cloud providers (additional)
    GCP_ADC = auto()
    AZURE_CLI = auto()
    # Package managers (additional)
    COMPOSER_AUTH = auto()
    HELM_CONFIG = auto()
    GRADLE_PROPERTIES = auto()
    # CI/CD platforms
    CIRCLECI_CONFIG = auto()
    GITLAB_CLI = auto()
    TRAVIS_CI_CONFIG = auto()
    # Databases
    PGPASS = auto()
    MYSQL_CONFIG = auto()
    # AI coding tools
    CLAUDE_CODE = auto()
    GEMINI_CLI = auto()
    AIDER_CONFIG = auto()
    CONTINUE_CONFIG = auto()
    # Messaging
    SLACK_CREDENTIALS = auto()
    # Generic credential files (catch-all for JSON files with tokens)
    GENERIC_CREDENTIAL = auto()
    # Deep scan (API-based comprehensive scanning)
    DEEP_SCAN = auto()
    # Desktop apps
    RAYCAST_CONFIG = auto()
    JOPLIN_CONFIG = auto()
    FACTORY_AUTH = auto()
    # Tier 1: High priority sources
    PIP_CONFIG = auto()
    CONTAINERS_AUTH = auto()
    GITHUB_COPILOT = auto()
    SHELL_HISTORY = auto()
    REDIS_CONFIG = auto()
    TERRAFORM_CREDENTIALS = auto()
    ONEPASSWORD_CLI = auto()
    # Tier 2: Developer tools
    HEROKU_CONFIG = auto()
    VERCEL_CONFIG = auto()
    NETLIFY_CONFIG = auto()
    SUPABASE_CONFIG = auto()
    FIREBASE_CONFIG = auto()
    STRIPE_CONFIG = auto()
    TWILIO_CONFIG = auto()
    OPENAI_CONFIG = auto()
    ANTHROPIC_CONFIG = auto()
    HUGGINGFACE_CONFIG = auto()
    DATABRICKS_CONFIG = auto()
    SNOWFLAKE_CONFIG = auto()
    DBT_CONFIG = auto()
    ZED_CONFIG = auto()
    VSCODE_CONFIG = auto()
    # Tier 3: Additional sources
    ORACLE_CLOUD_CONFIG = auto()
    DIGITALOCEAN_CONFIG = auto()
    SENTRY_CONFIG = auto()
    MAVEN_SETTINGS = auto()
    SBT_CREDENTIALS = auto()
    CONAN_CONFIG = auto()
    POETRY_CONFIG = auto()
    RCLONE_CONFIG = auto()
    S3CMD_CONFIG = auto()
    WIREGUARD_CONFIG = auto()
    OPENVPN_CONFIG = auto()
    BITWARDEN_CLI = auto()
    GITLAB_RUNNER = auto()
    # New Tier 1: Additional high priority sources
    CURSOR_CONFIG = auto()
    MONGODB_CONFIG = auto()
    NUGET_CONFIG = auto()
    CLOUDFLARE_CONFIG = auto()
    PULUMI_CREDENTIALS = auto()
    # New Tier 2: Package managers and tools
    YARN_CONFIG = auto()
    CONDA_CONFIG = auto()
    ELASTICSEARCH_CONFIG = auto()
    DATADOG_CONFIG = auto()
    FLY_CONFIG = auto()
    CODY_CONFIG = auto()
    WINDSURF_CONFIG = auto()
    # Critical infrastructure sources
    AWS_SSO_CACHE = auto()
    GCLOUD_CREDENTIALS_DB = auto()
    NGROK_CONFIG = auto()
    ANSIBLE_VAULT = auto()
    JENKINS_CLI = auto()
    TELEPORT_CONFIG = auto()
    HASHICORP_CONFIG = auto()
    POSTMAN_CONFIG = auto()
    HTTPIE_SESSIONS = auto()
    PASS_STORE = auto()
    # Cloud platforms and databases
    RAILWAY_CONFIG = auto()
    PLANETSCALE_CONFIG = auto()
    NEON_CONFIG = auto()
    LINEAR_CONFIG = auto()
    GRAFANA_CONFIG = auto()
    INFLUXDB_CONFIG = auto()
    # Secrets managers
    DOPPLER_CONFIG = auto()
    INFISICAL_CONFIG = auto()
    # Encryption
    AGE_KEYS = auto()
    SOPS_CONFIG = auto()
    SSH_CONFIG = auto()
    # Mobile development
    FASTLANE_CONFIG = auto()
    EXPO_CONFIG = auto()
    SHOPIFY_CONFIG = auto()
    COCOAPODS_CONFIG = auto()
    # Shell sync
    ATUIN_CONFIG = auto()
    # API/REST clients
    INSOMNIA_CONFIG = auto()
    BRUNO_CONFIG = auto()
    # Database GUI clients
    DBEAVER_CONFIG = auto()
    PGADMIN_CONFIG = auto()
    TABLEPLUS_CONFIG = auto()
    # Communication
    SLACK_DESKTOP = auto()
    # Kubernetes/Infrastructure
    K3S_CONFIG = auto()
    LENS_CONFIG = auto()
    ARGOCD_CONFIG = auto()
    RANCHER_CONFIG = auto()
    # Terminal
    WARP_CONFIG = auto()
    FIG_CONFIG = auto()
    # FTP/File Transfer
    FILEZILLA_CONFIG = auto()
    CYBERDUCK_CONFIG = auto()
    # CI/CD
    BUILDKITE_CONFIG = auto()
    DRONE_CONFIG = auto()
    # Message Queues
    RABBITMQ_CONFIG = auto()
    CONFLUENT_CONFIG = auto()
    # Atlassian
    ATLASSIAN_CLI = auto()


@dataclass
class SecretMetadata:
    """Metadata about where a secret was discovered."""

    source_type: SourceType
    source_path: str
    secret_name: str

    # API response fields (only populated for DEEP_SCAN secrets)
    # These store the analysis results to avoid re-calling the API
    detector_name: Optional[str] = field(default=None)
    validity: Optional[str] = field(default=None)
    known_secret: bool = field(default=False)
    incident_url: Optional[str] = field(default=None)
    # Field name where the secret was found (from API matches[].name)
    match_name: Optional[str] = field(default=None)


@dataclass
class GatheredSecret:
    """A secret discovered during machine scanning."""

    value: str
    metadata: SecretMetadata


__all__ = [
    "GatheredSecret",
    "SecretMetadata",
    "SourceType",
]
