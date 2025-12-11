"""
Exclusion constants for machine scanning.
"""

# Directories to ignore during traversal (ignore-list approach for comprehensive scanning)
IGNORED_DIRECTORIES = {
    # Version control
    ".git",
    ".hg",
    ".svn",
    # Package managers / dependencies
    "node_modules",
    ".npm",
    ".yarn",
    ".pnpm-store",
    # Python
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".eggs",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    # Build outputs
    "dist",
    "build",
    "target",
    "_build",
    # Caches (typically large, low value) - macOS
    ".cache",
    ".local/share/Trash",
    ".Trash",
    "Library/Caches",
    # Caches - Windows (under user home, e.g., C:\\Users\\<user>\\AppData)
    "AppData/Local/Temp",
    "AppData/Local/Microsoft/Windows/INetCache",
    "AppData/Local/pip/cache",
    # Application caches with low credential value
    ".gradle/caches",
    ".m2/repository",
    ".cargo/registry",
    ".rustup",
    # IDE/editor state
    ".idea",
    ".vscode",
    ".vs",
    # Logs
    "logs",
    ".logs",
}

# Path patterns to exclude (matched against full path)
# These are converted to regexes and applied in addition to user-provided exclusions.
DEFAULT_EXCLUSION_PATTERNS = {
    # Apple Wallet passes (any OS) - authenticationToken is provider-generated,
    # not a user credential. Used for pass updates, not account access.
    "**/*.pkpass/",
    # App update framework caches (macOS)
    "**/org.sparkle-project.Sparkle/",
    # Package manager caches and source directories
    "**/.bun/install/cache/",
    # Rust crate source cache - extracted third-party crate sources
    # See: https://doc.rust-lang.org/cargo/guide/cargo-home.html
    "**/.cargo/registry/src/",
    "**/.cargo/registry/cache/",
    # macOS Caches directory (Cargo, Homebrew, etc.)
    "**/Library/Caches/*/cargo/",
    "**/Library/Caches/Homebrew/",
    # Python installed packages - third-party libs that may contain test data
    # See: https://docs.python.org/3/library/site.html
    "**/site-packages/",
    # Test directories - contain test fixtures, not real secrets
    "**/tests/",
    # NixOS store - contains third-party packages with test data
    # Common in OrbStack, NixOS, and nix package manager
    "**/nix/store/",
    "**/nixos/nix/store/",
    # SDKs with example/test data
    "**/google-cloud-sdk/",
    # Files handled by dedicated sources (avoid duplicate detection in deep scan)
    # These sources extract specific tokens; deep scan would find generic entropy
    "**/.config/raycast/config.json",
    "**/.config/joplin-desktop/settings.json",
    "**/.factory/auth.json",
    "**/.gemini/oauth_creds.json",
    # Claude Code app preferences - contains session IDs, not credentials
    "**/.claude.json",
    # AMP IDE local session tokens - auto-generated per workspace, local-only
    "**/.local/share/amp/ide/",
    # Chromium-based browser extension declarativeNetRequest rules - extension config, not credentials
    # Applies to Chrome, Edge, Brave, Comet, Arc, and other Chromium browsers
    # See: https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
    "**/DNR Extension Rules/",
    # Apple iCloud/CloudKit sync data - binary plists, not user credentials
    "**/group.com.apple.stocks/",
    "**/com.apple.siri.findmy/",
    # 1Password internal settings - high-entropy app config, not user secrets
    # 2BUA8C4S2C is AgileBits' Apple Team ID, same for all 1Password users
    "**/2BUA8C4S2C.com.1password/",
    # Firefox addons.json - contains addon metadata (names, versions, store URLs), not credentials
    # amoListingURL field triggers false positive "Generic Password" detection
    "**/Firefox/Profiles/*/addons.json",
    # OrbStack virtual machines - contain Linux system files with test data
    "**/OrbStack/",
    # Conda/Mamba package caches - third-party packages with test data
    "**/miniconda*/pkgs/",
    "**/anaconda*/pkgs/",
    "**/mambaforge*/pkgs/",
    "**/miniforge*/pkgs/",
    "**/.conda/pkgs/",
    # Go module cache - third-party modules with test data
    "**/go/pkg/mod/",
    # Ruby gems cache - third-party gems with test data
    "**/.gem/ruby/*/cache/",
    "**/.gem/ruby/*/gems/",
    "**/.bundle/cache/",
    # Composer (PHP) cache
    "**/.composer/cache/",
    # Maven local repository (already in IGNORED_DIRECTORIES but add pattern too)
    "**/.m2/repository/",
    # Gradle caches
    "**/.gradle/caches/",
    "**/.gradle/wrapper/",
    # npm/yarn/pnpm caches
    "**/.npm/_cacache/",
    "**/.yarn/cache/",
    "**/.pnpm-store/",
    # Homebrew Cask downloads
    "**/Homebrew/Cask/",
    "**/Caskroom/",
    # JetBrains IDE system files
    "**/JetBrains/*/system/",
    # VSCode extensions - third-party code
    "**/.vscode/extensions/",
    "**/Code/User/globalStorage/",
    # Xcode derived data
    "**/DerivedData/",
    "**/Xcode/DerivedData/",
    # CocoaPods cache
    "**/CocoaPods/Pods/",
    "**/.cocoapods/repos/",
    # Swift Package Manager cache
    "**/.swiftpm/",
    "**/SourcePackages/checkouts/",
    # Android SDK - system files
    "**/Android/Sdk/",
    # Flutter cache
    "**/.pub-cache/",
    # Elm packages
    "**/.elm/*/packages/",
    # Hex (Elixir) packages
    "**/.hex/packages/",
    "**/.mix/archives/",
    # Stack (Haskell) packages
    "**/.stack/",
    # Cabal (Haskell) packages
    "**/.cabal/packages/",
    # OPAM (OCaml) packages
    "**/.opam/",
    # Raco (Racket) packages
    "**/.racket/",
    # Julia packages
    "**/.julia/packages/",
    # R packages
    "**/R/x86_64-*/library/",
    "**/R/*/library/",
    # Tex Live
    "**/texlive/",
    "**/texmf-dist/",
}

# Keys that are typically not secrets and should be excluded
EXCLUDED_ENV_KEYS = {
    # Standard shell/system
    "HOME",
    "HOSTNAME",
    "HOST",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LOGNAME",
    "MAIL",
    "OLDPWD",
    "PATH",
    "PORT",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PWD",
    "SHELL",
    "SHLVL",
    "TERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "TMPDIR",
    "USER",
    "USERNAME",
    "_",
    # Zsh-specific
    "ZSH",
    "ZSH_THEME",
    "ZSH_VERSION",
    "ZSH_CACHE_DIR",
    "ZSH_COMPDUMP",
    "ZSH_CUSTOM",
    "ZSH_DISABLE_COMPFIX",
    "ZSH_HIGHLIGHT_HIGHLIGHTERS",
    "ZDOTDIR",
    "FPATH",
    "HISTFILE",
    "HISTSIZE",
    "SAVEHIST",
    "HISTCONTROL",
    "HISTIGNORE",
    # Bash-specific
    "BASH",
    "BASH_VERSION",
    "BASH_VERSINFO",
    "BASH_ENV",
    "BASH_ALIASES",
    "BASH_COMPLETION_COMPAT_DIR",
    "BASHPID",
    "BASHOPTS",
    "SHELLOPTS",
    "PROMPT_COMMAND",
    "PROMPT_DIRTRIM",
    # Terminal colors/display
    "LSCOLORS",
    "LS_COLORS",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "GREP_OPTIONS",
    "GREP_COLOR",
    "GREP_COLORS",
    "GCC_COLORS",
    "COLUMNS",
    "LINES",
    # User preference programs (paths/names, not secrets)
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
    # XDG directories
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "XDG_RUNTIME_DIR",
    # macOS specific
    "MANPATH",
    "INFOPATH",
    "COLORTERM",
    "COMMAND_MODE",
    "SECURITYSESSIONID",
    "LAUNCHINSTANCEID",
    "__CF_USER_TEXT_ENCODING",
    "__CFBUNDLEIDENTIFIER",
    "TERMINFO",
    "GPG_TTY",
    # Homebrew (paths, not secrets)
    "HOMEBREW_PREFIX",
    "HOMEBREW_CELLAR",
    "HOMEBREW_REPOSITORY",
    # Terminal emulators
    "GHOSTTY_RESOURCES_DIR",
    "GHOSTTY_SHELL_FEATURES",
    "GHOSTTY_BIN_DIR",
    "ITERM_SESSION_ID",
    "ITERM_PROFILE",
    "TERMINAL_EMULATOR",
    "KONSOLE_VERSION",
    "KONSOLE_DBUS_SESSION",
    # Development tools (paths/config, not secrets)
    "BUN_INSTALL",
    "PNPM_HOME",
    "VIRTUAL_ENV",
    "PDM_PROJECT_ROOT",
    "PDM_RUN_CWD",
    "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV",
    "PYENV_ROOT",
    "PYENV_SHELL",
    "NVM_DIR",
    "NVM_BIN",
    "GOPATH",
    "GOROOT",
    "CARGO_HOME",
    "RUSTUP_HOME",
    # Session IDs (random but not secrets)
    "ATUIN_SESSION",
    "ATUIN_HISTORY_ID",
    "STARSHIP_SESSION_KEY",
    "VSCODE_IPC_HOOK",
    "VSCODE_GIT_IPC_HANDLE",
    # SSH/GPG (socket paths and connection info, not secrets)
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "SSH_CONNECTION",
    "SSH_CLIENT",
    "SSH_TTY",
    "GPG_AGENT_INFO",
    # Windows system variables (paths/identifiers, not secrets)
    "ALLUSERSPROFILE",
    "APPDATA",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PSMODULEPATH",
    "PUBLIC",
    "SESSIONNAME",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERPROFILE",
    "WINDIR",
    # Cloud provider identifiers (not secrets)
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_PROFILE",
    "AWS_DEFAULT_OUTPUT",
    "GOOGLE_CLOUD_PROJECT",
    "CLOUDSDK_CORE_PROJECT",
    "CLOUDSDK_CORE_ACCOUNT",
    "AZURE_RESOURCE_GROUP",
    # Vault/secrets manager URLs (not secrets themselves)
    "VAULT_ADDR",
    "VAULT_NAMESPACE",
    "VAULT_SKIP_VERIFY",
    # Kubernetes identifiers (not secrets)
    "KUBECONFIG",
    "KUBE_CONTEXT",
    "KUBE_NAMESPACE",
    "KUBERNETES_SERVICE_HOST",
    "KUBERNETES_SERVICE_PORT",
    "KUBERNETES_PORT",
    # Terraform identifiers (not secrets)
    "TF_WORKSPACE",
    "TF_CLI_CONFIG_FILE",
    "TF_DATA_DIR",
    # CI/CD identifiers (not secrets)
    "CI",
    "CI_JOB_ID",
    "CI_PIPELINE_ID",
    "GITHUB_RUN_ID",
    "GITHUB_WORKFLOW",
    "GITHUB_REPOSITORY",
    "GITHUB_ACTOR",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_EVENT_NAME",
    "GITLAB_CI",
    "GITLAB_USER_LOGIN",
    "CIRCLECI",
    "TRAVIS",
    "JENKINS_URL",
    "BUILD_NUMBER",
    # Linux/systemd specific
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "MANAGERPID",
    "NOTIFY_SOCKET",
    "SYSTEMD_EXEC_PID",
    # D-Bus (Linux)
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_STARTER_ADDRESS",
    "DBUS_STARTER_BUS_TYPE",
    # Wayland/X11 display (not secrets)
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DESKTOP_SESSION",
    "GDK_BACKEND",
    "QT_QPA_PLATFORM",
    "QT_QPA_PLATFORMTHEME",
    # Snap/Flatpak (Linux package managers)
    "SNAP",
    "SNAP_NAME",
    "SNAP_REVISION",
    "SNAP_INSTANCE_NAME",
    "FLATPAK_ID",
    # Linux debuginfo (debug symbol server URLs, not secrets)
    "DEBUGINFOD_URLS",
    "DEBUGINFOD_IMA_CERT_PATH",
}

# Prefixes for environment variable names that are typically not secrets
EXCLUDED_ENV_PREFIXES = (
    "OTEL_",  # OpenTelemetry config
    "LC_",  # Locale settings
    "XDG_",  # XDG Base Directory
    "LESS",  # Less pager config
    "LS_",  # ls command config
    "DBUS_",  # D-Bus configuration (Linux)
    "SYSTEMD_",  # systemd-related (Linux)
    "SNAP_",  # Snap package manager (Linux)
    "NIX_",  # Nix package manager (paths, not secrets)
    "FNM_",  # Fast Node Manager (Node version manager config)
    "__MISE_",  # mise (formerly rtx) version manager
    "__CF",  # macOS CoreFoundation internals
    "ZSH_",  # Zsh shell config
    "BASH_",  # Bash shell config
    "COMP_",  # Bash/Zsh completion config
    "HIST",  # Shell history config
    "PROMPT_",  # Shell prompt config
    "P9K_",  # Powerlevel9k/Powerlevel10k Zsh theme
    "POWERLEVEL9K_",  # Powerlevel9k theme
    "POWERLEVEL10K_",  # Powerlevel10k theme
    "_P9K_",  # Powerlevel9k internals
    "OMZ_",  # Oh My Zsh
    "_OMZ_",  # Oh My Zsh internals
    "ZINIT_",  # Zinit Zsh plugin manager
    "ZPLUG_",  # Zplug Zsh plugin manager
    "ANTIBODY_",  # Antibody Zsh plugin manager
    "ANTIGEN_",  # Antigen Zsh plugin manager
    "ASDF_",  # asdf version manager
    "MISE_",  # mise version manager (without underscore prefix)
    "RTX_",  # rtx version manager (old name for mise)
    "DIRENV_",  # direnv environment switcher
    "_DIRENV_",  # direnv internals
    "STARSHIP_",  # Starship prompt
    "ATUIN_",  # Atuin shell history
    "MCFLY_",  # McFly shell history
)
