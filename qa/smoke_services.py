"""Deterministic registries and mock data APIs for the smoke matrix's scenario cases.

A scenario (qa/smoke/scenarios/*.toml) says which fixture packages exist, how old each release is and
which advisories cover them. `seed()` turns it into files, and `scenario_services()` serves them on an
internal Docker network that has no route to the internet:

    verdaccio   the npm registry (Verdaccio 7.1.2, no uplinks, storage seeded from disk)
    pypi        PEP 691 / PyPI JSON / pypiserver, one container with qa/services/serve.py ...
    mocks       ... which is also OSV, EPSS, download counts, and a 404 for GitHub and changelog IQ
    nexus       Nexus Repository Community Edition, only when a case names the `nexus` scenario

Real uv, pip, npm and pnpm install from these, so a refused install is the package manager's own, and
a request that tries to leave the network fails the case. Ages are written as `-3d` and resolved once
per run, because a cutoff is relative to the day the installer runs.
"""

import base64
import gzip
import hashlib
import io
import json
import logging
import re
import shlex
import subprocess
import tarfile
import tomllib
import zipfile
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import Version
from update_strategies_regression import FixtureError, reject_unknown_keys

SCENARIOS_DIR = Path(__file__).resolve().parent / "smoke" / "scenarios"
VERDACCIO_IMAGE = "verdaccio/verdaccio:7.1.2"
VERDACCIO_URL = "http://verdaccio:4873"
PYPI_URL = "http://pypi:8080"
MOCKS_URL = "http://mocks:8080"
HEALTH_CHECKS = (f"{VERDACCIO_URL}/-/ping", f"{PYPI_URL}/health")
NEXUS_IMAGE = "sonatype/nexus3:3.99.0"
NEXUS_URL = "http://nexus:8081"
# The image's documented first login, kept by NEXUS_SECURITY_RANDOMPASSWORD=false; the network is internal.
NEXUS_ADMIN = "admin:admin123"
NEXUS_ENV = (
    "NEXUS_SECURITY_RANDOMPASSWORD=false",
    # The image sizes its heap at 2.7 GB, and the cases' containers run beside it.
    "INSTALL4J_ADD_VM_PARAMS=-Xms512m -Xmx1g -XX:MaxDirectMemorySize=1g"
    " -Djava.util.prefs.userRoot=/nexus-data/javaprefs",
)
# Verdaccio's image runs as this uid, and writes into its config and storage while it serves.
VERDACCIO_UID = 10001
REQUIRES_PYTHON = ">=3.9"
# Same for every advisory: nothing the scenarios check depends on how bad it is, only that it is a CVE.
CVSS_SCORE = "7.5"
# The date every fixed timestamp that is not a release age falls back to.
EPOCH = "2026-01-01T00:00:00Z"

# What a step in a scenario case runs with, on top of the matrix's own. The registries are left out
# on purpose: OSS IQ has to find them in the project's own config, which is what P2 reads.
SCENARIO_ENV = {
    "OSSIQ_OSV_API_URL": f"{MOCKS_URL}/osv/v1",
    "OSSIQ_EPSS_API_URL": f"{MOCKS_URL}/epss",
    "OSSIQ_CHANGELOGIQ_API_URL": f"{MOCKS_URL}/changelogiq",
    "OSSIQ_PYPISTATS_API_URL": f"{MOCKS_URL}/pypistats",
    "OSSIQ_NPM_DOWNLOADS_API_URL": f"{MOCKS_URL}/npm-downloads",
    "PIP_INDEX_URL": f"{PYPI_URL}/simple",
    "PIP_TRUSTED_HOST": "pypi",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    "npm_config_audit": "false",
    "npm_config_fund": "false",
    "npm_config_update_notifier": "false",
    "UV_PYTHON_DOWNLOADS": "never",
}

SCENARIO_KEYS = frozenset({"packages", "advisories"})
PACKAGE_KEYS = frozenset({"name", "releases", "downloads"})
RELEASE_KEYS = frozenset({"version", "age", "dependencies"})
ADVISORY_KEYS = frozenset({"id", "aliases", "packages", "introduced", "fixed", "epss"})
AGE = re.compile(r"-(\d+)d")

logger = logging.getLogger("ossiq-qa.services")


@dataclass(frozen=True)
class Release:
    version: str
    age: str
    """Days before the run started, as `-3d`."""
    dependencies: Mapping[str, str] = field(default_factory=dict)
    """What the release requires, as npm ranges: written to the npm registry only."""


@dataclass(frozen=True)
class FixturePackage:
    """A package that exists on both registries, under the same name."""

    name: str
    releases: tuple[Release, ...]
    downloads: int


@dataclass(frozen=True)
class Advisory:
    id: str
    aliases: tuple[str, ...]
    packages: tuple[str, ...]
    fixed: str
    """Every release from `introduced` up to, not including, this one is affected."""
    epss: float
    introduced: str = "0"


@dataclass(frozen=True)
class Scenario:
    name: str
    packages: tuple[FixturePackage, ...]
    advisories: tuple[Advisory, ...]


def resolve_age(age: str, now: datetime) -> datetime:
    """Turn `-3d` into the instant three days before *now*.

    Raises:
        FixtureError: When *age* is not a number of days in the past.
    """
    if (match := AGE.fullmatch(age)) is None:
        raise FixtureError(f"age {age!r}: expected days in the past, like -3d")
    return now - timedelta(days=int(match[1]))


def load_scenario(path: Path) -> Scenario:
    """Read one scenario file.

    Raises:
        FixtureError: On an unknown key, a missing field, an age that does not parse, or an advisory
            that names a package the scenario does not define.
    """
    where = path.name
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    reject_unknown_keys(where, raw, SCENARIO_KEYS)
    packages = []
    for entry in raw.get("packages", []):
        reject_unknown_keys(f"{where} package", entry, PACKAGE_KEYS)
        releases = []
        for release in entry.get("releases", []):
            reject_unknown_keys(f"{where} {entry.get('name')} release", release, RELEASE_KEYS)
            resolve_age(release["age"], datetime.now(UTC))
            releases.append(Release(release["version"], release["age"], release.get("dependencies", {})))
        packages.append(FixturePackage(entry["name"], tuple(releases), entry.get("downloads", 100_000)))
    names = {package.name for package in packages}
    for package in packages:
        for release in package.releases:
            if unknown := set(release.dependencies) - names:
                where_release = f"{where} {package.name} {release.version}"
                raise FixtureError(f"{where_release}: unknown dependency {', '.join(sorted(unknown))}")
    advisories = []
    for entry in raw.get("advisories", []):
        reject_unknown_keys(f"{where} advisory", entry, ADVISORY_KEYS)
        unknown = set(entry["packages"]) - names
        if unknown:
            raise FixtureError(f"{where} advisory {entry['id']}: unknown package(s) {', '.join(sorted(unknown))}")
        advisories.append(
            Advisory(
                id=entry["id"],
                aliases=tuple(entry.get("aliases", [])),
                packages=tuple(entry["packages"]),
                fixed=entry["fixed"],
                epss=float(entry["epss"]),
                introduced=entry.get("introduced", "0"),
            )
        )
    return Scenario(path.stem, tuple(packages), tuple(advisories))


def sha256_b64(content: bytes) -> str:
    """A wheel RECORD's hash: urlsafe base64 of the digest, without padding."""
    return base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()


def wheel_filename(name: str, version: str) -> str:
    # A wheel spells a pre-release the PEP 440 way: "2.0.0-rc.2" would not parse as a file name.
    return f"{name.replace('-', '_')}-{Version(version)}-py3-none-any.whl"


def wheel(name: str, version: str) -> bytes:
    """A pure-Python wheel that holds nothing but its version, byte-identical on every call."""
    version = str(Version(version))
    module, info = name.replace("-", "_"), f"{name.replace('-', '_')}-{version}.dist-info"
    files = {
        f"{module}/__init__.py": f'__version__ = "{version}"\n'.encode(),
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        f"Requires-Python: {REQUIRES_PYTHON}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: ossiq-qa\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = "".join(f"{path},sha256={sha256_b64(content)},{len(content)}\n" for path, content in files.items())
    files[f"{info}/RECORD"] = f"{record}{info}/RECORD,,\n".encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            # A fixed date and mode: the zip's own timestamps would make every run's file differ.
            entry = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type, entry.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            archive.writestr(entry, content)
    return out.getvalue()


def npm_tarball(name: str, version: str, dependencies: Mapping[str, str]) -> bytes:
    """An npm tarball that holds nothing but its version; mtime 0 in both the tar and the gzip header."""
    manifest: dict[str, Any] = {"name": name, "version": version, "main": "index.js"}
    if dependencies:
        manifest["dependencies"] = dict(dependencies)
    files = {
        "package/package.json": json.dumps(manifest, indent=2) + "\n",
        "package/index.js": f'module.exports = "{version}";\n',
    }
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path, text in files.items():
                content = text.encode()
                entry = tarfile.TarInfo(path)
                entry.size, entry.mtime, entry.mode = len(content), 0, 0o644
                archive.addfile(entry, io.BytesIO(content))
    return out.getvalue()


def iso(moment: datetime, digits: int = 3) -> str:
    """UTC with a `Z`: npm's `time` has milliseconds, PEP 700's `upload-time` microseconds."""
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[: 20 + digits] + "Z"


def affected_versions(advisory: Advisory, package: FixturePackage) -> list[str]:
    introduced, fixed = Version(advisory.introduced), Version(advisory.fixed)
    return [release.version for release in package.releases if introduced <= Version(release.version) < fixed]


def osv_record(advisory: Advisory, scenario: Scenario) -> dict[str, Any]:
    """The advisory as OSV serves it: affected in both ecosystems from `introduced` up to the fix."""
    by_name = {package.name: package for package in scenario.packages}
    return {
        "id": advisory.id,
        "aliases": list(advisory.aliases),
        "summary": f"Fixture advisory {advisory.id}",
        "details": "Written by the OSS IQ QA scenarios; it describes no real vulnerability.",
        "published": EPOCH,
        "modified": EPOCH,
        "severity": [{"type": "CVSS_V3", "score": CVSS_SCORE}],
        "affected": [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": advisory.introduced}, {"fixed": advisory.fixed}]}
                ],
                "versions": affected_versions(advisory, by_name[name]),
            }
            for name in advisory.packages
            for ecosystem in ("npm", "PyPI")
        ],
    }


VERDACCIO_CONFIG = """\
# No uplinks and no proxy: a package that is not seeded is a 404, never a fetch from npmjs.
storage: /verdaccio/storage/data
web:
  enable: false
auth:
  htpasswd:
    file: /verdaccio/storage/htpasswd
    max_users: 100
uplinks: {}
packages:
  # Only alice reads @acme/secret. bob can read the rest of @acme, and nobody who is not logged in can.
  '@acme/secret':
    access: alice
  '@acme/*':
    access: $authenticated
  '**':
    access: $all
log: { type: stdout, format: pretty, level: http }
"""


def write_verdaccio(package: FixturePackage, root: Path, now: datetime) -> None:
    """Write the package where Verdaccio reads it: a packument and a tarball per release, with backdated `time`."""
    directory = root / "storage" / "data" / package.name
    directory.mkdir(parents=True)
    versions, attachments, times = {}, {}, {}
    for release in package.releases:
        tarball = npm_tarball(package.name, release.version, release.dependencies)
        # A scoped package's tarball is named without its scope: @acme/lib-1.0.0.tgz would be a path.
        filename = f"{package.name.rpartition('/')[2]}-{release.version}.tgz"
        (directory / filename).write_bytes(tarball)
        shasum = hashlib.sha1(tarball).hexdigest()  # noqa: S324 - npm's `shasum` field is SHA-1
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()
        versions[release.version] = {
            "name": package.name,
            "version": release.version,
            "main": "index.js",
            "_id": f"{package.name}@{release.version}",
            "dist": {
                "shasum": shasum,
                "integrity": integrity,
                "tarball": f"{VERDACCIO_URL}/{package.name}/-/{filename}",
            },
        }
        if release.dependencies:
            versions[release.version]["dependencies"] = dict(release.dependencies)
        attachments[filename] = {"shasum": shasum, "version": release.version}
        times[release.version] = iso(resolve_age(release.age, now))
    ordered = sorted(package.releases, key=lambda release: Version(release.version))
    stable = [release for release in ordered if not Version(release.version).is_prerelease]
    packument = {
        "name": package.name,
        "versions": versions,
        # As npm publishes it: a pre-release goes under another tag, so `latest` stays on a stable one.
        "dist-tags": {"latest": (stable or ordered)[-1].version},
        "time": {"created": min(times.values()), "modified": max(times.values()), **times},
        "_distfiles": {},
        "_attachments": attachments,
        "_uplinks": {},
        "_rev": "1-0000000000000000",
    }
    (directory / "package.json").write_text(json.dumps(packument, indent=2), encoding="utf-8")


def write_pypi(package: FixturePackage, packages_dir: Path, now: datetime) -> dict[str, Any]:
    """Write the wheels pypiserver serves; return what the index page and JSON API list about them."""
    files = []
    for release in package.releases:
        content = wheel(package.name, release.version)
        filename = wheel_filename(package.name, release.version)
        (packages_dir / filename).write_bytes(content)
        files.append(
            {
                "version": str(Version(release.version)),
                "filename": filename,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
                "upload_time": iso(resolve_age(release.age, now), digits=6),
            }
        )
    return {"requires_python": REQUIRES_PYTHON, "files": files}


def open_up(path: Path) -> None:
    """Make a tree readable and writable by any uid, so Verdaccio's can write into what the host's user made."""
    for entry in (path, *path.rglob("*")):
        entry.chmod(entry.stat().st_mode | (0o777 if entry.is_dir() else 0o666))


def seed(scenario: Scenario, root: Path, now: datetime) -> None:
    """Write everything the services read under *root*, resolving every age against *now*.

    Args:
        scenario: What exists, how old it is and what is vulnerable.
        root: An empty directory; the tree under it is what `scenario_services` mounts.
        now: The instant `-3d` counts back from.
    """
    (root / "verdaccio" / "conf").mkdir(parents=True)
    (root / "verdaccio" / "conf" / "config.yaml").write_text(VERDACCIO_CONFIG, encoding="utf-8")
    (root / "packages").mkdir()
    pypi: dict[str, Any] = {}
    pypi_private: dict[str, Any] = {}
    for package in scenario.packages:
        write_verdaccio(package, root / "verdaccio", now)
        # A scope is an npm idea: PyPI has no name for it.
        if not package.name.startswith("@"):
            # `acme-*` lives on the private index only (`acme-pypi`, see qa/services/serve.py), never the public one.
            target = pypi_private if package.name.startswith("acme-") else pypi
            target[canonicalize_name(package.name)] = write_pypi(package, root / "packages", now)
    open_up(root / "verdaccio")

    affected: dict[str, dict[str, dict[str, list[str]]]] = {"npm": {}, "PyPI": {}}
    for advisory in scenario.advisories:
        for package in (p for p in scenario.packages if p.name in advisory.packages):
            for ecosystem, name in (("npm", package.name), ("PyPI", canonicalize_name(package.name))):
                versions = affected[ecosystem].setdefault(name, {})
                for version in affected_versions(advisory, package):
                    versions.setdefault(version, []).append(advisory.id)
    data = {
        "now": now.isoformat(),
        "pypi": pypi,
        "pypi_private": pypi_private,
        "osv": {"affected": affected, "vulns": {a.id: osv_record(a, scenario) for a in scenario.advisories}},
        "epss": {alias: a.epss for a in scenario.advisories for alias in a.aliases if alias.startswith("CVE-")},
        "downloads": {package.name: package.downloads for package in scenario.packages},
    }
    (root / "data.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


def seed_nexus(scenario: Scenario, directory: Path) -> str:
    """Write *scenario*'s packages under *directory* and return the script that loads them into Nexus.

    The script runs on the network with *directory* at `/seed`. Each format gets a `-private` hosted
    repository (the `@acme/` and `acme-` packages), a `-public-copy` one (the rest) and an `-all` group
    over both. Anonymous access is off already: alice reads everything, and bob everything but
    `@acme/nexus-secret`, which Nexus refuses him with a 403.
    """
    api = f"{NEXUS_URL}/service/rest/v1"
    admin = ["curl", "-fsS", "-u", NEXUS_ADMIN]

    def call(method: str, path: str, body: Any) -> str:
        headers = ["-o", "/dev/null", "-X", method, "-H", "content-type: application/json"]
        return shlex.join([*admin, *headers, "-d", json.dumps(body), f"{api}/{path}"])

    def role(name: str, privileges: list[str]) -> str:
        return call("POST", "security/roles", {"id": name, "name": name, "description": "", "privileges": privileges})

    def reads(fmt: str) -> list[str]:
        return [f"nx-repository-view-{fmt}-{fmt}-all-{action}" for action in ("read", "browse")]

    storage = {"blobStoreName": "default", "strictContentTypeValidation": True}
    lines = [
        # Community Edition refuses uploads until its EULA is accepted; the project owner agreed to it for these runs.
        f'curl -fsS -u {NEXUS_ADMIN} {api}/system/eula | sed -E \'s/"accepted" *: *false/"accepted": true/\''
        f" | curl -fsS -u {NEXUS_ADMIN} -X POST -H 'content-type: application/json' -d @- {api}/system/eula",
        call("PUT", "security/realms/active", ["NexusAuthenticatingRealm", "NpmToken"]),  # NpmToken: npm's Bearer login
    ]
    for fmt in ("npm", "pypi"):
        for kind in ("private", "public-copy"):
            hosted = {"name": f"{fmt}-{kind}", "online": True, "storage": {**storage, "writePolicy": "allow"}}
            lines.append(call("POST", f"repositories/{fmt}/hosted", hosted))
        members = {"memberNames": [f"{fmt}-private", f"{fmt}-public-copy"]}
        group = {"name": f"{fmt}-all", "online": True, "storage": storage, "group": members}
        lines.append(call("POST", f"repositories/{fmt}/group", group))
    selector = {"name": "not-nexus-secret", "description": "", "expression": 'path =~ "^(?!/@acme/nexus-secret).*"'}
    not_secret = {
        "name": "npm-all-not-secret", "description": "", "actions": ["READ", "BROWSE"],
        "format": "npm", "repository": "npm-all", "contentSelector": "not-nexus-secret",
    }  # fmt: skip
    lines += [
        call("POST", "security/content-selectors", selector),
        call("POST", "security/privileges/repository-content-selector", not_secret),
        role("qa-all", reads("npm") + reads("pypi")),
        role("qa-no-secret", ["npm-all-not-secret", *reads("pypi")]),
    ]
    for user, user_role in (("alice", "qa-all"), ("bob", "qa-no-secret")):
        account = {
            "userId": user, "firstName": user, "lastName": "qa", "emailAddress": f"{user}@example.invalid",
            "password": f"{user}-pass-123", "status": "active", "roles": [user_role],
        }  # fmt: skip
        lines.append(call("POST", "security/users", account))
    for package in scenario.packages:
        kind = "private" if package.name.startswith(("@acme/", "acme-")) else "public-copy"
        for release in package.releases:
            # `%2f`: a scoped tarball and an unscoped one would otherwise share a file name.
            tarball = f"{package.name.replace('/', '%2f')}-{release.version}.tgz"
            uploads = [("npm", tarball, npm_tarball(package.name, release.version, release.dependencies))]
            if not package.name.startswith("@"):
                wheel_name = wheel_filename(package.name, release.version)
                uploads.append(("pypi", wheel_name, wheel(package.name, release.version)))
            for fmt, filename, content in uploads:
                (directory / filename).write_bytes(content)
                asset = f"{fmt}.asset=@/seed/{filename}"
                lines.append(shlex.join([*admin, "-F", asset, f"{api}/components?repository={fmt}-{kind}"]))
    return "\n".join(lines)


def network_name(run_id: str) -> str:
    """The internal network of a run, which every step of a scenario case joins."""
    return f"ossiq-qa-{run_id}"


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def start(
    network: str, name: str, aliases: tuple[str, ...], mounts: Mapping[Path, str], *image_and_command: str
) -> None:
    """Start a detached container on *network*, reachable as each of *aliases*."""
    args = ["run", "-d", "--name", name, "--network", network]
    for alias in aliases:
        args += ["--network-alias", alias]
    for host, target in mounts.items():
        args += ["-v", f"{host}:{target}"]
    docker(*args, *image_and_command)


@contextmanager
def scenario_services(scenario: Scenario, run_dir: Path, run_id: str, image: str, now: datetime) -> Generator[str]:
    """Seed *scenario*, start its services, and yield the name of the internal network they are on.

    Nexus starts too when the scenario includes `nexus`. On exit every container's log is saved next to
    the run's other logs, then the containers and the network are removed, whether the run passed or not.

    Args:
        scenario: The scenario every case of this run shares.
        run_dir: The run's log directory; the seeded tree and the service logs go under it.
        run_id: Names the network and the containers, so concurrent runs do not collide.
        image: The QA image, which carries qa/services/serve.py.
        now: When the run started; ages count back from it.

    Raises:
        subprocess.CalledProcessError: Docker refused a command, or a service never became healthy.
    """
    root = run_dir / "scenario"
    seed(scenario, root, now)
    network = network_name(run_id)
    containers = {"verdaccio": f"{network}-verdaccio", "services": f"{network}-services"}
    health_checks = HEALTH_CHECKS
    nexus_script = None
    if "nexus" in scenario.name.split("+"):
        (root / "nexus").mkdir()
        nexus_script = seed_nexus(load_scenario(SCENARIOS_DIR / "nexus.toml"), root / "nexus")
        containers["nexus"] = f"{network}-nexus"
        health_checks += (f"{NEXUS_URL}/service/rest/v1/status/writable",)
    docker("network", "create", "--internal", network)
    try:
        verdaccio_mounts = {
            root / "verdaccio" / "conf": "/verdaccio/conf",
            root / "verdaccio" / "storage": "/verdaccio/storage",
        }
        # `acme` is the same server under a second host, so a scope routed there gets its own token and
        # a package that only answers a logged-in request proves which host the request went to.
        start(network, containers["verdaccio"], ("verdaccio", "acme"), verdaccio_mounts, VERDACCIO_IMAGE)
        service_mounts = {root / "packages": "/scenario/packages:ro", root / "data.json": "/scenario/data.json:ro"}
        start(
            network, containers["services"], ("pypi", "mocks", "acme-pypi"), service_mounts,
            image, "/opt/qa-services/bin/python", "/opt/qa-services-app/serve.py",
        )  # fmt: skip
        if nexus_script is not None:
            start(
                network,
                containers["nexus"],
                ("nexus",),
                {},
                *(f for env in NEXUS_ENV for f in ("-e", env)),
                NEXUS_IMAGE,
            )
        for url in health_checks:
            # 180: Nexus starts in about 20 s on an idle machine, and far slower on a busy one.
            curl = [
                "curl",
                "-fsS",
                "--retry",
                "180",
                "--retry-delay",
                "1",
                "--retry-all-errors",
                "-o",
                "/dev/null",
                url,
            ]
            docker("run", "--rm", "--network", network, image, *curl)
        if nexus_script is not None:
            docker(
                "run",
                "--rm",
                "--network",
                network,
                "-v",
                f"{root / 'nexus'}:/seed:ro",
                image,
                "sh",
                "-ec",
                nexus_script,
            )
        logger.info(f"scenario {scenario.name}: services up on {network}")
        yield network
    finally:
        for name, container in containers.items():
            logs = docker("logs", container, check=False)
            (run_dir / f"service-{name}.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
            docker("rm", "-f", container, check=False)
        docker("network", "rm", network, check=False)
