"""
Domain-specific exceptions.
"""

from ossiq.domain.github_auth import RAISE_LIMIT_ADVICE, DeviceChallenge


class ApplicationError(Exception):
    """Base class for application-specific errors."""

    title: str = "Error"
    hint: str | None = None

    def __init__(self, message: str = "", hint: str | None = None):
        super().__init__(message)
        if hint is not None:
            self.hint = hint

    def render(self) -> str:
        """Render as plain text for a surface that has no panel to draw.

        The title and the hint are the whole point of this exception — dropping them left MCP
        agents staring at a bare class name with no indication of what to do about it. `cli.py`
        renders the same three parts as a Rich panel instead.

        Returns:
            "title: message", plus the hint on its own line when one is set.
        """
        text = f"{self.title}: {self}"
        return f"{text}\n{self.hint}" if self.hint else text


class InvalidConfiguration(ApplicationError):
    """Raised when a setting in the config file or the environment holds a value OSS IQ cannot use."""

    title = "Invalid Configuration"
    hint = "Correct the setting named above in your config file or environment, then run the command again."


class InvalidPolicyFile(ApplicationError):
    """Raised when a project's .ossiq.yaml cannot be read or breaks the policy schema."""

    title = "Invalid policy file"
    hint = "Correct the entries named above in the project's .ossiq.yaml, then run the command again."


class GithubRateLimitError(ApplicationError):
    """Raised when the GitHub API rate limit is exceeded."""

    title = "GitHub Rate Limit"
    hint = RAISE_LIMIT_ADVICE

    def __init__(self, remaining: str, total: str, reset_time: str):
        self.remaining = remaining
        self.total = total
        self.reset_time = reset_time
        message = f"GitHub API rate limit exceeded. Limit: {remaining} of {total} remaining. Resets at: {reset_time}."
        super().__init__(message)


class GithubAuthRequired(ApplicationError):
    """Raised when a scan needs a GitHub login the user has not approved yet."""

    title = "GitHub Login Required"
    hint = "Approve the login on GitHub, then run the command again."

    def __init__(self, challenge: DeviceChallenge):
        self.challenge = challenge
        super().__init__(f"Open {challenge.verification_uri} and enter the code {challenge.user_code}.")


class GithubAuthDenied(ApplicationError):
    """Raised when the user cancels the login on GitHub's authorization page."""

    title = "GitHub Login Denied"
    hint = "Run `ossiq auth login` to try again, or set OSSIQ_GITHUB_TOKEN."


class GithubAuthTimeout(ApplicationError):
    """Raised when the login code expires before the user approves it."""

    title = "GitHub Login Expired"
    hint = "Run `ossiq auth login` to get a new code."


class GithubLoginUnavailable(ApplicationError):
    """Raised when GitHub will not issue a login code: unreachable, refused, or an unusable answer."""

    title = "GitHub Login Unavailable"
    hint = "Check your connection and run `ossiq auth login` again."


class NoLoginInProgress(ApplicationError):
    """Raised when a login is to be resumed but none was started."""

    title = "Nothing To Resume"
    hint = "Run `ossiq auth login`."

    def __init__(self) -> None:
        super().__init__("No GitHub login is in progress.")


class CredentialStoreUnavailable(ApplicationError):
    """Raised when the system keyring cannot be used: absent, locked, refused or unresponsive."""

    title = "Credential Store Unavailable"
    hint = "Set OSSIQ_GITHUB_TOKEN to use a token without the system keyring."


class UnableLoadPackage(ApplicationError):
    """
    The registry returned nothing for any package the scan asked about, or the one package asked about
    """

    title = "Package Load Failed"
    hint = "Check the package name, your network connection and the registry URL, then run the command again."

    def __init__(self, package: str):
        self.package = package
        super().__init__(f"Unable to load package: {package}")


class PackageNotOnRegistry(UnableLoadPackage):
    """Every registry answered "not found" for the one package asked about: the name is wrong, or private."""

    title = "Package Not Found"
    hint = "Check the spelling. A private package needs the registry login its project already uses."


class RegistryAuthError(ApplicationError):
    """A registry refused every package request, so the credential (or the lack of one) is the cause."""

    title = "Registry Refused Access"
    # Only a fallback: the scan always passes a hint that names the setting the login comes from.
    hint = "Check the login your package manager sends to this registry, then run the command again."

    def __init__(self, host: str, hint: str | None = None):
        self.host = host
        super().__init__(f"{host} refused every package request.", hint=hint)


class UnusableRegistryUrl(ApplicationError):
    """A registry or index the project's config names has a URL OSS IQ cannot ask.

    Falling back to the default registry instead would ask it, and the public services, for names
    that may be private, and read whatever another publisher put under them there.
    """

    title = "Unusable Registry URL"
    hint = "Correct the line so it names an http:// or https:// URL, then run the command again."

    def __init__(self, line: str, variable: str | None = None):
        self.line = line
        self.variable = variable
        if variable is None:
            super().__init__(f"`{line}` in your package manager's config is not an http(s) URL.")
        else:
            super().__init__(
                f"`{line}` in your package manager's config reads `{variable}`, which is not set.",
                hint=f"Set {variable} to the registry URL, then run the command again.",
            )


class DestinationDoesntExist(ApplicationError):
    """
    If there's no destination found
    """

    title = "Destination Not Found"
    hint = "Verify the output path exists before running."


class ProjectPathNotFoundError(ApplicationError):
    title = "Project Not Found"
    hint = "Verify the path points to a valid npm or PyPI project."


class UnknownProjectPackageManager(ApplicationError):
    title = "Unknown Package Manager"
    hint = (
        "ossiq supports npm (package.json), PyPI with a lockfile (pyproject.toml + uv.lock or "
        "pylock.toml), PyPI via a plain [project].dependencies section (pyproject.toml, no "
        "lockfile required), and classic pip (requirements.txt)."
    )


class PackageManagerLockfileParsingError(ApplicationError):
    title = "Lockfile Parse Error"
    hint = "Regenerate the lockfile (e.g. `uv lock` or `npm install`) and try again."


class UnknownPackageVersion(ApplicationError):
    title = "Unknown Package Version"
    hint = "Check the package registry for available versions."


class PackageManagerExecutionError(ApplicationError):
    title = "Update Failed"
    hint = "The manifest has been restored to its original state. Review the output above for details."


class PackageManagerOperationUnsupported(ApplicationError):
    title = "Not Supported"
    hint = "OSS IQ can scan this project but cannot change it yet. Make the change with your package manager."


class PackageManagerUpdateIncomplete(ApplicationError):
    title = "Update Incomplete"
    hint = (
        "Updates that did install are kept. An override you wrote, or a release-age setting, can hold a "
        "package where it is: check them, then run `ossiq plan` again."
    )


class UpgradeSessionError(ApplicationError):
    """Raised when an `ossiq upgrade` subcommand cannot run in the session's current state."""

    title = "Upgrade Session"
    hint = "Run `ossiq upgrade status` to see where the session stands."


class UnknownEcosystem(ApplicationError):
    title = "Unknown Ecosystem"
    hint = "Provided ecosystem is not recognized among supported ecosystems (NPM, etc...)"


class SecurityDataIncomplete(ApplicationError):
    title = "Security Data Incomplete"
    hint = (
        "A security-tier run whose vulnerability data did not arrive reports 'nothing to do' "
        "identically to a clean project. Re-run when the source is reachable, or pass "
        "--allow-partial to accept the result as incomplete."
    )


class RuntimeNotProvided(ApplicationError):
    """Raised when an MCP caller omits the runtime its project runs on."""

    title = "Runtime Not Provided"
    hint = (
        'Pass `runtime`, keyed by the project\'s registry: {"node": "<node -v>"} for npm or '
        '{"python": "<python --version>"} for PyPI, taken from the same shell that runs the '
        "project's tests. Pass \"unknown\" if you can't tell; never guess."
    )


class InvalidRuntime(ApplicationError):
    """Raised when a provided runtime doesn't fit the scanned project."""

    title = "Invalid Runtime"
    hint = (
        'An npm or pnpm project takes {"node": ...}, optionally with its own "npm" or "pnpm" version; '
        'a PyPI project takes {"python": ...}.'
    )
