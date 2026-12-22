"""Helper functions for the Trufflehog agent"""

import json
import logging
import os
import re
from typing import Any, cast
from urllib import parse

import magic

logger = logging.getLogger(__name__)


def construct_repository_asset_directory(repository_url: str, commit_hash: str) -> str:
    """Construct the repository extraction directory name used in multi-asset scans.

    Args:
        repository_url: URL of the repository asset.
        commit_hash: Commit hash checked out for the repository asset.

    Returns:
        Directory name composed from the repository name and commit hash.

    Raises:
        ValueError: If the URL does not include a usable repository name.
    """
    parsed_url: parse.ParseResult = parse.urlparse(repository_url)
    repository_path: str = parsed_url.path
    if len(repository_path) == 0:
        repository_path = repository_url

    repository_name: str = os.path.basename(repository_path.rstrip("/"))
    if repository_name.endswith(".git") is True:
        repository_name = repository_name[: -len(".git")]
    if len(repository_name) == 0:
        raise ValueError(
            f"Repository URL has no repository name segment: {repository_url!r}"
        )
    return f"{repository_name}_{commit_hash}"


def construct_repository_archive_asset_directory(content_url: str) -> str:
    """Construct the archive extraction directory name from its uploaded content URL.

    The asset identifier is expected immediately after the ``uploads`` path
    segment, as in ``https://example.com/uploads/<uuid>/archive/main.zip``.
    Malformed archive URLs that carry no ``uploads`` segment, or no asset
    identifier after it, are rejected rather than falling back to an unrelated
    path segment.

    Args:
        content_url: URL of the uploaded repository archive.

    Returns:
        The asset directory name derived from the content URL.

    Raises:
        ValueError: If the content URL has no ``uploads`` segment or no asset
            identifier immediately after it.
    """
    parsed_url: parse.ParseResult = parse.urlparse(content_url)
    path_segments: list[str] = [
        segment for segment in parsed_url.path.split("/") if len(segment) > 0
    ]
    try:
        uploads_index: int = path_segments.index("uploads")
    except ValueError as e:
        raise ValueError(
            f"Repository archive content_url has no `uploads` segment: {content_url!r}"
        ) from e
    if uploads_index + 1 >= len(path_segments):
        raise ValueError(
            f"Repository archive content_url has no asset identifier after "
            f"`uploads`: {content_url!r}"
        )
    return path_segments[uploads_index + 1]


def should_exclude_path(
    path: str | None, exclude_path_regexes: list[str] | None
) -> bool:
    """Report whether a file path matches one of the exclusion regex patterns.

    Args:
        path: The file path reported in the message, or None.
        exclude_path_regexes: List of regex patterns to match against the path.

    Returns:
        True if the path matches at least one pattern and should be skipped,
        False otherwise.
    """
    if path is None or exclude_path_regexes is None or len(exclude_path_regexes) == 0:
        return False
    for pattern in exclude_path_regexes:
        try:
            matched = re.search(pattern, path)
        except re.error as e:
            logger.warning("Invalid exclude_path_regexes regex %r: %s", pattern, e)
            continue
        if matched is not None:
            logger.info(
                "Skipping file %s: path matches exclude pattern %r.", path, pattern
            )
            return True
    return False


IRRELEVANT_FILE_PATHS = [
    "res/color",
    "res/drawable",
    "res/anim",
    "res/layout",
    "assets/dexopt",
    ".properties",
    "PhoneNumberAlternate",
    "PhoneNumberMetadata",
]


def load_newline_json(byte_data: bytes) -> list[dict[str, Any]]:
    """Convertes bytes to a list of dictionaries.

    Args:
        result: the message to be parsed into a list of dictionaries.

    Returns:
        A list of dictionaries.
    """
    string = byte_data.decode("utf-8")
    data_list = string.split("\n")
    return [json.loads(element) for element in data_list if element != ""]


def prune_reports(
    reports: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Prune the list of dictionaries from duplicates.

    Args:
        reports: list of secrets found by trufflehog.

    Returns:
        A list of unique secret dictionaries.
    """
    dedup_set = set()
    unique_reports = []
    for secret in reports:
        if secret.get("Raw", "") not in dedup_set:
            unique_reports.append(secret)
        dedup_set.add(secret["Raw"])
    return unique_reports


def escape_backtick(text: str) -> str:
    """Escapes backticks in the given text.
    Replaces each occurrence of a backtick (`) in the input text with a backslash followed by a backtick (\\`).
    Args:
        text: The input text containing backticks.
    Returns:
        The modified text with backticks escaped.
    """
    return text.replace("`", r"\`")


# A GCP service-account email identifies a service account principal. It is not
# key material; TruffleHog's GCP detector reports this email as ``Raw`` while
# keeping the service-account credential JSON in ``RawV2`` / ``SecretParts``.
_GCP_SERVICE_ACCOUNT_EMAIL_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9-]*@(?:[a-z0-9-]+\.)+gserviceaccount\.com$"
)
_GCP_PRIVATE_KEY_FIELD = "private_key"


def is_gcp_service_account_email(token: str) -> bool:
    """Report whether ``token`` is a GCP service-account email address.

    Args:
        token: The secret token reported by TruffleHog.

    Returns:
        True when the token has the shape of a GCP service-account email, False
        otherwise.
    """
    return _GCP_SERVICE_ACCOUNT_EMAIL_PATTERN.fullmatch(token) is not None


def _parse_gcp_credential_json(value: object) -> dict[str, Any] | None:
    """Parse a GCP credential JSON value, returning None when it is not valid."""
    if isinstance(value, str) is False:
        return None
    credential_json = cast(str, value)
    if len(credential_json) == 0:
        return None
    try:
        decoded = json.loads(credential_json)
    except (ValueError, RecursionError):
        return None
    if isinstance(decoded, dict) is False:
        return None
    return cast(dict[str, Any], decoded)


def gcp_finding_has_private_key(finding: dict[str, Any]) -> bool:
    """Report whether a TruffleHog GCP finding carries private-key material.

    TruffleHog's GCP detector sets ``Raw`` to the service-account email and
    stores the complete service-account credential JSON in ``RawV2`` and
    ``SecretParts["key"]``. A service-account email alone is an identity, not a
    secret; only a non-empty ``private_key`` in the credential is key material.

    Args:
        finding: One TruffleHog finding dictionary.

    Returns:
        True when ``RawV2`` or ``SecretParts["key"]`` contains a GCP credential
        JSON with a non-empty ``private_key``, False otherwise.
    """
    credential_values: list[object] = [finding.get("RawV2")]
    secret_parts = finding.get("SecretParts")
    if isinstance(secret_parts, dict):
        credential_values.append(secret_parts.get("key"))
    for credential_value in credential_values:
        credentials = _parse_gcp_credential_json(credential_value)
        if credentials is None:
            continue
        private_key = credentials.get(_GCP_PRIVATE_KEY_FIELD)
        if isinstance(private_key, str) and len(private_key.strip()) > 0:
            return True
    return False


def is_gcp_service_account_email_only_finding(finding: dict[str, Any]) -> bool:
    """Report whether a GCP finding only names a service-account email.

    Args:
        finding: One TruffleHog finding dictionary.

    Returns:
        True when the finding is from the GCP detector, its reported token is a
        GCP service-account email, and its credential JSON has no non-empty
        private key, False otherwise.
    """
    if finding.get("DetectorName") != "GCP":
        return False
    secret_token = finding.get("Raw") or finding.get("Redacted")
    if isinstance(secret_token, str) is False:
        return False
    token = cast(str, secret_token)
    if is_gcp_service_account_email(token) is False:
        return False
    return gcp_finding_has_private_key(finding) is False


def get_file_type(filename: str, file_content: bytes) -> str:
    """Method responsible for getting the file type.
    Args:
        filename: Name of the file.
        file_content: Content of the file.
    Returns:
        File type as a string.
    """
    magic_type = magic.from_buffer(file_content)
    magic_mime_type = magic.from_buffer(file_content, mime=True)
    if any(irrelevant_path in filename for irrelevant_path in IRRELEVANT_FILE_PATHS):
        return "irrelevant"
    if (
        magic_type == "Android binary XML"
        and filename.endswith("AndroidManifest.xml") is True
    ):
        return "android_manifest"
    if magic_type == "Android binary XML":
        return "android_binary_xml"
    if filename.endswith((".js", ".jsbundle")):
        return "js"
    if filename.endswith(".html"):
        return "html"
    if filename.endswith(".dll"):
        return "dll"
    if filename.endswith(".plist") and magic_type == "Apple binary property list":
        return "binary_plist"
    if filename.endswith(".plist") and magic_type.startswith("XML"):
        return "xml_plist"
    if filename.endswith(".xml"):
        return "xml"
    if magic_mime_type.startswith("image/"):
        return "image"
    if filename.endswith(".json"):
        return "json"
    if (
        magic_mime_type.startswith("font/")
        or "Font Format" in magic_type
        or filename.endswith(".otf")
    ):
        return "font"
    if filename.endswith(".css"):
        return "css"
    if filename.endswith(".apk"):
        return "apk"
    if filename.endswith(".ipa"):
        return "ipa"
    if filename.endswith(".xapk"):
        return "xapk"
    return "unknown"
