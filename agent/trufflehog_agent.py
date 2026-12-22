"""Trufflehog agent."""

import collections
import json
import logging
import os
import pathlib
import re
import subprocess
import tempfile
from typing import Any
from urllib import parse

import tenacity
from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.kb import kb
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin
from ostorlab.assets import (
    android_store,
    domain_name,
    harmonyos_store,
    ios_store,
)
from ostorlab.assets import repository as repository_asset
from ostorlab.assets import repository_archive as repository_archive_asset
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import (
    input_type_handler,
    utils,
)

BLACKLISTED_FILE_TYPES = [
    "image",
    "apple_image",
    "font",
    "css",
    "apk",
    "xapk",
    "ipa",
    "irrelevant",
]
LOGS_LOCK_KEY = "trufflehog_logs_lock"
LOGS_SET_KEY = "trufflehog_logs"
MAX_LOGS_BATCH_SIZE = 1000
LOCK_RETRIES = 3
LOCK_RETRY_DELAY = 2
ASSETS_CODE_PATH = "/code"
ASSET_DIRECTORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
REPOSITORY_SELECTOR = "v3.asset.repository"
REPOSITORY_ARCHIVE_SELECTOR = "v3.asset.file.repository_archive"
APP_METADATA_KEYS = ("android_metadata", "ios_metadata", "harmonyos_metadata")


logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    level="INFO",
    force=True,
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
)

logger = logging.getLogger(__name__)


def _process_file(content: bytes) -> bytes | None:
    with tempfile.NamedTemporaryFile() as target_file:
        target_file.write(content)
        target_file.seek(0)
        input_file = target_file.name
        cmd_output = TruffleHogAgent.run_scanner("filesystem", input_file)
    return cmd_output


def _get_app_metadata(data: dict[str, Any]) -> dict[str, Any]:
    """The android, ios or harmonyos metadata of a message, empty when it does not name its app."""
    return {key: data[key] for key in APP_METADATA_KEYS if data.get(key)}


def _get_app_asset(
    app_metadata: dict[str, Any],
) -> (
    android_store.AndroidStore
    | ios_store.IOSStore
    | harmonyos_store.HarmonyOSStore
    | None
):
    """The store asset of the app named by android, ios or harmonyos metadata, None without one."""
    package_name = (app_metadata.get("android_metadata") or {}).get("package_name")
    if package_name is not None and package_name != "":
        return android_store.AndroidStore(package_name=package_name)
    bundle_id = (app_metadata.get("ios_metadata") or {}).get("bundle_id")
    if bundle_id is not None and bundle_id != "":
        return ios_store.IOSStore(bundle_id=bundle_id)
    bundle_name = (app_metadata.get("harmonyos_metadata") or {}).get("bundle_name")
    if bundle_name is not None and bundle_name != "":
        return harmonyos_store.HarmonyOSStore(bundle_name=bundle_name)
    return None


def _to_buffered_log_line(log_line: str, app_metadata: dict[str, Any]) -> bytes:
    """A log line as kept in Redis until its batch is scanned.

    It keeps the metadata of its app, since the scan done message that flushes the last batch does not name it.
    """
    return json.dumps({"line": log_line, **app_metadata}, sort_keys=True).encode()


def _group_buffered_log_lines(
    buffered_log_lines: set[bytes],
) -> list[tuple[dict[str, Any], bytes]]:
    """Join the buffered log lines of each app, so each app's lines are scanned and reported on their own."""
    log_lines_by_app: dict[str, list[str]] = collections.defaultdict(list)
    for buffered_log_line in buffered_log_lines:
        app_metadata = json.loads(buffered_log_line)
        log_line = app_metadata.pop("line")
        log_lines_by_app[json.dumps(app_metadata, sort_keys=True)].append(log_line)
    return [
        (json.loads(app_metadata), "\n".join(log_lines).encode())
        for app_metadata, log_lines in log_lines_by_app.items()
    ]


def _prepare_vulnerability_location(
    message: m.Message,
    file_path: str | None,
    content: bytes | None,
    app_metadata: dict[str, Any] | None = None,
) -> vuln_mixin.VulnerabilityLocation | None:
    """Prepare a `VulnerabilityLocation` instance with file path as vulnerability metadata and
    iOS/Android/HarmonyOS asset and their respective identifiers as asset metadata.

    The scanned log lines are located on the app of `app_metadata`, without an asset when it names none.
    """
    asset: (
        domain_name.DomainName
        | ios_store.IOSStore
        | android_store.AndroidStore
        | harmonyos_store.HarmonyOSStore
        | repository_asset.Repository
        | repository_archive_asset.RepositoryArchive
        | None
    ) = None
    metadata = []
    if message.selector == REPOSITORY_ARCHIVE_SELECTOR:
        content_url = message.data.get("content_url")
        if content_url is None:
            return None
        asset = repository_archive_asset.RepositoryArchive(
            content_url=str(content_url),
        )
        if file_path is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                    value=file_path,
                )
            )
    elif message.selector == REPOSITORY_SELECTOR:
        asset = repository_asset.Repository(
            repository_url=str(message.data.get("repository_url") or ""),
            commit_hash=str(message.data.get("commit_hash") or ""),
            provider=str(message.data.get("provider") or ""),
        )
        if file_path is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                    value=file_path,
                )
            )
    elif message.selector == "v3.asset.link":
        url = message.data.get("url")
        url_netloc = parse.urlparse(url).netloc
        asset = domain_name.DomainName(name=str(url_netloc))
        if url is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.URL,
                    value=url,
                )
            )
    elif (
        message.selector == "v3.capture.logs"
        or message.selector == "v3.report.event.scan.done"
    ):
        asset = _get_app_asset(app_metadata or {})
        if content is not None:
            metadata.append(
                vuln_mixin.VulnerabilityLocationMetadata(
                    metadata_type=vuln_mixin.MetadataType.LOG,
                    value=content.decode("utf-8", errors="ignore"),
                )
            )

    else:
        asset = _get_app_asset(message.data)
        if asset is None:
            return None

        metadata.append(
            vuln_mixin.VulnerabilityLocationMetadata(
                metadata_type=vuln_mixin.MetadataType.FILE_PATH,
                value=file_path or "",
            )
        )

    return vuln_mixin.VulnerabilityLocation(
        asset=asset,
        metadata=metadata,
    )


def _get_repository_file_path(vuln: dict[str, Any], scan_root: str) -> str | None:
    """Extract the file path TruffleHog reports for a repository finding."""
    source_data = vuln.get("SourceMetadata", {}).get("Data", {})
    source_details = source_data.get("Filesystem")
    if isinstance(source_details, dict) is False:
        return None
    file_path = source_details.get("file")
    if isinstance(file_path, str) is True and file_path != "":
        path = pathlib.Path(file_path)
        if path.is_absolute() is True:
            try:
                return str(path.relative_to(scan_root))
            except ValueError:
                return str(file_path)
        return str(file_path)
    return None


def _get_asset_directory(message: m.Message) -> str | None:
    """Resolve the extraction directory name for a repository-like asset message.

    Args:
        message: The message describing the asset being scanned.

    Returns:
        The asset directory name under the shared code path, ``None`` when the
        message does not describe a repository-like asset, is missing required
        fields, or when the directory name cannot be derived from a malformed
        asset URL (an empty string when the repository name cannot be derived).
    """
    if message.selector == REPOSITORY_SELECTOR:
        repository_url: str | None = message.data.get("repository_url")
        commit_hash: str | None = message.data.get("commit_hash")
        if (
            repository_url is None
            or repository_url == ""
            or commit_hash is None
            or commit_hash == ""
        ):
            logger.error(
                "Repository asset message is missing repository_url or "
                "commit_hash; cannot resolve asset directory.",
            )
            return None
        try:
            return utils.construct_repository_asset_directory(
                repository_url, commit_hash
            )
        except ValueError as e:
            logger.error(
                "Could not derive repository asset directory from metadata: %s",
                e,
            )
            return None
    if message.selector == REPOSITORY_ARCHIVE_SELECTOR:
        content_url: str | None = message.data.get("content_url")
        if content_url is None or content_url == "":
            logger.error(
                "Repository archive asset message is missing content_url; "
                "cannot resolve asset directory.",
            )
            return None
        try:
            return utils.construct_repository_archive_asset_directory(content_url)
        except ValueError as e:
            logger.error(
                "Could not derive repository archive asset directory from "
                "content_url: %s",
                e,
            )
            return None
    return None


def _compile_scope_urls_regex(scope_urls_regex: str | None) -> re.Pattern[str] | None:
    """Compile the scope regex once, when the agent starts.

    Args:
        scope_urls_regex: The scope regex, or None or "" for no filtering.

    Returns:
        The compiled regex, None without a scope regex, or a regex matching nothing when the scope regex is invalid,
        so an invalid scope puts every link out of scope and is only logged once.
    """
    if scope_urls_regex is None or scope_urls_regex == "":
        return None
    try:
        return re.compile(scope_urls_regex)
    except re.error as e:
        logger.error(
            "Invalid scope_urls_regex %s: %s. No link will be scanned.",
            scope_urls_regex,
            e,
        )
        return re.compile(r"(?!)")


class TruffleHogAgent(
    agent.Agent,
    agent_persist_mixin.AgentPersistMixin,
    vuln_mixin.AgentReportVulnMixin,
):
    """
    This class represents TruffleHog agent.
    this class uses the TruffleHog tool to scan files for secrets.
    """

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        """Construct necessary attributes of the TruffleHogAgent Agent instance."""
        super().__init__(agent_definition, agent_settings)
        agent_persist_mixin.AgentPersistMixin.__init__(self, agent_settings)
        self._scope_urls_pattern = _compile_scope_urls_regex(
            self.args.get("scope_urls_regex")
        )

    def _is_link_in_scope(self, link: str) -> bool:
        """Check whether a link matches the scope regex. Without a scope regex every link is in scope."""
        if self._scope_urls_pattern is None:
            return True
        if self._scope_urls_pattern.match(link) is not None:
            return True
        logger.info(
            "Link %s is not in scope %s", link, self._scope_urls_pattern.pattern
        )
        return False

    @tenacity.retry(
        stop=tenacity.stop_after_attempt(LOCK_RETRIES),
        wait=tenacity.wait_fixed(LOCK_RETRY_DELAY),
    )
    def _acquire_lock(self) -> bool:
        """Attempt to acquire Redis lock."""
        return self.set_add(LOGS_LOCK_KEY, "locked") is True

    def _process_logs(
        self, log_content: bytes | None, force_process: bool = False
    ) -> list[tuple[bytes | None, bytes, dict[str, Any]]]:
        """Process logs with Redis synchronization.

        Args:
            log_content: The buffered log line to add (empty if forcing processing)
            force_process: Whether to force processing regardless of batch size

        Returns:
            The scanner output, the scanned log lines and the app metadata of each app's lines if logs were
            processed, an empty list otherwise
        """
        scanned_logs: list[tuple[bytes | None, bytes, dict[str, Any]]] = []
        try:
            if self._acquire_lock():
                try:
                    if log_content is not None:
                        self.set_add(LOGS_SET_KEY, log_content)

                    if (
                        force_process is True
                        or self.set_len(LOGS_SET_KEY) >= MAX_LOGS_BATCH_SIZE
                    ):
                        logs = self.set_members(LOGS_SET_KEY)
                        if logs is not None and len(logs) > 0:
                            for (
                                app_metadata,
                                combined_content,
                            ) in _group_buffered_log_lines(logs):
                                scanned_logs.append(
                                    (
                                        _process_file(combined_content),
                                        combined_content,
                                        app_metadata,
                                    )
                                )
                            self.delete(LOGS_SET_KEY)
                finally:
                    self.delete(LOGS_LOCK_KEY)
        except Exception as e:
            logger.error(f"Failed to process logs: {e}")
            raise

        return scanned_logs

    def _report_logs_vulnz(
        self,
        scanned_logs: list[tuple[bytes | None, bytes, dict[str, Any]]],
        message: m.Message,
    ) -> None:
        """Report the secrets found in each app's log lines on that app."""
        for cmd_output, combined_content, app_metadata in scanned_logs:
            if cmd_output is None:
                continue
            self._report_vulnz(
                self._process_scanner_output(cmd_output),
                message,
                combined_content,
                scan_root=None,
                app_metadata=app_metadata,
            )

    def _report_vulnz(
        self,
        vulnz: list[dict[str, Any]],
        message: m.Message,
        content: bytes | None,
        scan_root: str | None,
        app_metadata: dict[str, Any] | None = None,
    ) -> None:
        for vuln in vulnz:
            secret_token = vuln.get("Raw") or vuln.get("Redacted")
            if secret_token is None:
                logger.error("Trying to emit a vulnerability with no secret: %s", vuln)
                continue
            secret_type = vuln.get("DetectorName")
            if utils.is_gcp_service_account_email_only_finding(vuln) is True:
                logger.info(
                    "Skipping GCP finding %r: service-account email carries no "
                    "private-key material.",
                    secret_token,
                )
                continue
            secret_token = utils.escape_backtick(secret_token)
            logger.info("Secret found : %s.", vuln["Redacted"])
            technical_detail = f"""Secret `{secret_token}` """
            if secret_type is not None:
                technical_detail += f"""of type `{secret_type}` """
            path = message.data.get("path")
            if (
                message.selector == REPOSITORY_SELECTOR
                or message.selector == REPOSITORY_ARCHIVE_SELECTOR
            ) and scan_root is not None:
                path = _get_repository_file_path(vuln, scan_root)

            if path is not None:
                technical_detail += f"""found in file `{path}`."""
            vulnerability_location = _prepare_vulnerability_location(
                message=message,
                file_path=path,
                content=content,
                app_metadata=app_metadata,
            )

            if vuln.get("Verified") is True:
                self.report_vulnerability(
                    entry=kb.KB.SECRETS_REVIEW,
                    risk_rating=vuln_mixin.RiskRating.HIGH,
                    technical_detail=technical_detail,
                    vulnerability_location=vulnerability_location,
                    dna=_compute_dna(
                        vuln_title=kb.KB.SECRETS_REVIEW.title,
                        vuln_location=vulnerability_location,
                        secret_token=secret_token,
                    ),
                )

    def _process_scanner_output(self, output: bytes) -> list[dict[str, Any]]:
        secrets = utils.load_newline_json(output)
        secrets = [
            secret
            for secret in secrets
            if utils.is_gcp_service_account_email_only_finding(secret) is False
        ]
        secrets = utils.prune_reports(secrets)
        return secrets

    @staticmethod
    def run_scanner(input_type: str, input_media: str) -> bytes | None:
        try:
            cmd_output = subprocess.check_output(
                ["trufflehog", input_type, input_media, "--json"]
            )
        except subprocess.CalledProcessError as e:
            logger.error("Error : %s", e)
            return None
        return cmd_output

    def process(self, message: m.Message) -> None:
        """
        Runs the trufflehog tool ont the file/link received.

        Args:
            message: the message containing the trufflehog tool input file.

        Returns:<
            None.
        """
        logger.debug("Processing input and Starting trufflehog.")

        cmd_output: bytes | None = None
        scan_root: str | None = None
        if message.selector.startswith("v3.asset.link"):
            link = message.data.get("url", "")
            link_type = input_type_handler.get_link_type(link)
            if link_type is None:
                return
            if self._is_link_in_scope(link) is False:
                return
            logger.info("Processing link %s of type %s", link, link_type)
            cmd_output = self.run_scanner(link_type, link)
        elif (
            message.selector == REPOSITORY_SELECTOR
            or message.selector == REPOSITORY_ARCHIVE_SELECTOR
        ):
            asset_directory = _get_asset_directory(message)
            if asset_directory is None or len(asset_directory) == 0:
                logger.error(
                    "Unable to determine asset directory for message %s. "
                    "Skipping scan.",
                    message.selector,
                )
                return
            if ASSET_DIRECTORY_PATTERN.fullmatch(asset_directory) is None:
                logger.error(
                    "Refusing to scan invalid asset directory %r.", asset_directory
                )
                return
            assets_code_path = os.path.normpath(ASSETS_CODE_PATH)
            unresolved_repository_code_path = os.path.normpath(
                os.path.join(ASSETS_CODE_PATH, asset_directory)
            )
            # Validate the unresolved path before resolving symlinks: a symlinked
            # asset directory such as `/code/repo_x -> /code` would otherwise pass
            # the post-realpath check and cause a broad `/code` scan.
            if (
                os.path.commonpath([assets_code_path, unresolved_repository_code_path])
                != assets_code_path
            ):
                logger.error(
                    "Refusing to scan asset directory outside %s: %r.",
                    ASSETS_CODE_PATH,
                    asset_directory,
                )
                return
            repository_code_path = os.path.realpath(unresolved_repository_code_path)
            real_assets_code_path = os.path.realpath(assets_code_path)
            # Require the resolved path to be a strict descendant of the shared
            # code path: a symlinked asset directory such as
            # `/code/repo_x -> /code` would resolve to `/code` itself and cause a
            # broad scan of every asset.
            if (
                repository_code_path == real_assets_code_path
                or os.path.commonpath([real_assets_code_path, repository_code_path])
                != real_assets_code_path
            ):
                logger.error(
                    "Refusing to scan asset directory outside %s: %r.",
                    ASSETS_CODE_PATH,
                    asset_directory,
                )
                return
            repository_path = pathlib.Path(repository_code_path)
            if repository_path.is_dir() is False:
                logger.error(
                    "Repository path %s is not available. Ensure shared volume is mounted.",
                    repository_code_path,
                )
                return
            scan_root = repository_code_path
            logger.info(
                "Processing %s asset from %s",
                message.selector,
                repository_code_path,
            )
            cmd_output = self.run_scanner("filesystem", repository_code_path)
        elif message.selector.startswith("v3.asset.file"):
            path = message.data.get("path", "")
            if (
                utils.should_exclude_path(path, self.args.get("exclude_path_regexes"))
                is True
            ):
                return
            content = message.data.get("content", b"")
            file_type = utils.get_file_type(filename=path, file_content=content)
            if file_type in BLACKLISTED_FILE_TYPES:
                logger.debug(
                    "Skipping file %s with blacklisted type %s", path, file_type
                )
                return
            logger.info("Processing file %s with type %s", path, file_type)
            cmd_output = _process_file(content)
        elif message.selector.startswith("v3.capture.logs"):
            content = message.data.get("message", "")
            if content is not None:
                app_metadata = _get_app_metadata(message.data)
                # The log collector sends up to 500 device log lines per message, joined
                # with a new line. Each line is stored on its own as before batching.
                for log_line in content.split("\n"):
                    if len(log_line) == 0:
                        continue
                    # Report each scan right away, so a second scan in the same message can't drop its findings.
                    self._report_logs_vulnz(
                        self._process_logs(
                            _to_buffered_log_line(log_line, app_metadata),
                            force_process=False,
                        ),
                        message,
                    )
        elif message.selector == "v3.report.event.scan.done":
            logger.info("Processing scan done message.")
            self._report_logs_vulnz(
                self._process_logs(log_content=None, force_process=True), message
            )
        elif message.selector.startswith("v3.capture.request_response"):
            response = message.data.get("response", {})
            request = message.data.get("request", {})
            logger.info(
                "Processing request and response content for url %s",
                request.get("url", ""),
            )
            content = response.get("body", b"") + b"\n" + request.get("body", b"")
            cmd_output = _process_file(content)
        if cmd_output is None:
            return

        logger.debug("Parsing trufflehog output.")

        secrets = self._process_scanner_output(cmd_output)

        self._report_vulnz(secrets, message, None, scan_root)


def _compute_dna(
    vuln_title: str,
    vuln_location: vuln_mixin.VulnerabilityLocation | None,
    secret_token: str,
) -> str:
    """Compute a deterministic, debuggable DNA representation for a vulnerability.
    Args:
        vuln_title: The title of the vulnerability.
        vuln_location: The location of the vulnerability.
        secret_token: The founded secret.
    Returns:
        A deterministic JSON representation of the vulnerability DNA.
    """
    dna_data: dict[str, Any] = {"title": vuln_title}

    if vuln_location is not None:
        location_dict: dict[str, Any] = vuln_location.to_dict()
        # The LOG metadata holds the whole batch of scanned log lines, which changes from one batch to the next,
        # so the same secret logged in two batches keeps one DNA.
        location_dict["metadata"] = [
            metadata
            for metadata in location_dict["metadata"]
            if metadata["type"] != vuln_mixin.MetadataType.LOG.name
        ]
        sorted_location_dict = _sort_dict(location_dict)
        dna_data["location"] = sorted_location_dict

    if secret_token is not None:
        dna_data["secret_token"] = secret_token

    return json.dumps(dna_data, sort_keys=True)


def _sort_dict(dictionary: dict[str, Any] | list[Any]) -> dict[str, Any] | list[Any]:
    """Recursively sort dictionary keys and lists within.
    Args:
        dictionary: The dictionary to sort.
    Returns:
        A sorted dictionary or list.
    """
    if isinstance(dictionary, dict):
        return {k: _sort_dict(v) for k, v in sorted(dictionary.items())}
    if isinstance(dictionary, list):
        return sorted(
            dictionary,
            key=lambda x: (
                json.dumps(x, sort_keys=True) if isinstance(x, dict) else str(x)
            ),
        )
    return dictionary


if __name__ == "__main__":
    logger.info("Starting agent ...")
    TruffleHogAgent.main()
