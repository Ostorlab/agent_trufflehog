"""Unittest for truflehog agent."""

import json
import logging
import pathlib
from collections.abc import Callable

import pytest
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import trufflehog_agent


def testTruffleHog_whenGCPDetectorMatchesServiceAccountEmail_notReportVulnerability(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A GCP service-account email without private-key material is not a secret."""
    email = "vault-service-account@api-project-609180564266.iam.gserviceaccount.com"
    mocker.patch(
        "subprocess.check_output",
        return_value=json.dumps(
            {
                "DetectorName": "GCP",
                "Verified": True,
                "Raw": email,
                "Redacted": email,
            }
        ).encode(),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "vault/vault-sa-file-secret.yml",
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 0


def testTruffleHog_whenGCPDetectorMatchesServiceAccountKey_reportVulnerability(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A GCP finding carrying a private key is still reported as a secret."""
    email = "vault-service-account@api-project-609180564266.iam.gserviceaccount.com"
    credential = json.dumps(
        {
            "type": "service_account",
            "client_email": email,
            "private_key": "-----BEGIN PRIVATE KEY-----\nMIIFAKE==\n-----END PRIVATE KEY-----\n",
        }
    )
    mocker.patch(
        "subprocess.check_output",
        return_value=json.dumps(
            {
                "DetectorName": "GCP",
                "Verified": True,
                "Raw": email,
                "RawV2": credential,
                "Redacted": email,
            }
        ).encode(),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "vault/vault-sa-file-secret.yml",
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    assert agent_mock[0].data.get("risk_rating") == "HIGH"


def testTruffleHog_whenGCPDetectorMatchesServiceAccountEmailWithEmptyPrivateKey_notReportVulnerability(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """An empty private_key does not turn a service-account email into a secret."""
    email = "vault-service-account@api-project-609180564266.iam.gserviceaccount.com"
    credential = json.dumps({"type": "service_account", "private_key": ""})
    mocker.patch(
        "subprocess.check_output",
        return_value=json.dumps(
            {
                "DetectorName": "GCP",
                "Verified": True,
                "Raw": email,
                "RawV2": credential,
                "Redacted": email,
            }
        ).encode(),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "vault/vault-sa-file-secret.yml",
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 0


def testTruffleHog_whenKeylessGCPFindingPrecedesKeyedFinding_reportsKeyedFinding(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A keyless email-only result cannot shadow a keyed result with the same Raw."""
    email = "vault-service-account@api-project-609180564266.iam.gserviceaccount.com"
    keyless_finding = {
        "DetectorName": "GCP",
        "Verified": True,
        "Raw": email,
        "Redacted": email,
    }
    keyed_finding = {
        "DetectorName": "GCP",
        "Verified": True,
        "Raw": email,
        "Redacted": email,
        "RawV2": json.dumps(
            {"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----"}
        ),
    }
    mocker.patch(
        "subprocess.check_output",
        return_value=(
            json.dumps(keyless_finding) + "\n" + json.dumps(keyed_finding) + "\n"
        ).encode(),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "vault/vault-sa-file-secret.yml",
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    assert agent_mock[0].data.get("risk_rating") == "HIGH"


def testTruffleHog_whenNonGCPDetectorMatchesServiceAccountEmail_stillReports(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Suppression is scoped to the GCP detector; other detectors still report."""
    email = "vault-service-account@api-project-609180564266.iam.gserviceaccount.com"
    mocker.patch(
        "subprocess.check_output",
        return_value=json.dumps(
            {
                "DetectorName": "URI",
                "Verified": True,
                "Raw": email,
                "Redacted": email,
            }
        ).encode(),
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "vault/vault-sa-file-secret.yml",
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    assert agent_mock[0].data.get("risk_rating") == "HIGH"


def testTruffleHog_whenFileHasFinding_reportVulnerabilities(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Tests running the agent on a file and parsing the json output."""

    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Git":{"commit":"77b2a3e56973785a52ba4ae4b8dac61d4bac016f",'
        b'"file":"keys","email":"counter 003ccounter@counters-MacBook-Air.local003e",'
        b'"repository":"https://github.com/trufflesecurity/test_keys","timestamp":"2022-06-16 10:27:56 -0700"'
        b',"line":3}}},"SourceID":0,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":17,'
        b'"DetectorName":"URI","DecoderName":"BASE64","Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com",'
        b'"ExtraData":null,"StructuredData":null}',
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "/tmp/path/file.txt",
            "android_metadata": {"package_name": "a.b.c"},
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["dna"]
        == '{"location": {"android_store": {"package_name": "a.b.c"}, "metadata": [{"type": "FILE_PATH", "value": "/tmp/path/file.txt"}]}, "secret_token": "https://admin:admin@the-internet.herokuapp.com", "title": "Secret information stored in the application"}'
    )
    assert agent_mock[0].selector == "v3.report.vulnerability"
    vulnerability = agent_mock[0].data
    assert vulnerability["technical_detail"] is not None
    assert (
        "Secret `https://admin:admin@the-internet.herokuapp.com` of type `URI` found"
        in vulnerability["technical_detail"]
    )
    assert vulnerability["risk_rating"] == "HIGH"
    assert vulnerability["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vulnerability["vulnerability_location"]["metadata"][0]["value"]
        == "/tmp/path/file.txt"
    )
    assert vulnerability["vulnerability_location"]["android_store"] is not None
    assert (
        vulnerability["vulnerability_location"]["android_store"]["package_name"]
        == "a.b.c"
    )


def testSubprocessParameter_whenProcessingFile_beValid(
    scan_message_file: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )

    trufflehog_agent_file.process(scan_message_file)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "filesystem"
    assert args[3] == "--json"


def testSubprocessParameter_whenProcessingLogs_beValid(
    scan_message_logs: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Test that logging processing triggers scanner when MAX_LOGS_BATCH_SIZE is reached."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    # Mock to trigger processing immediately
    mocker.patch("agent.trufflehog_agent.MAX_LOGS_BATCH_SIZE", 1)

    trufflehog_agent_file.process(scan_message_logs)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "filesystem"
    assert args[3] == "--json"


def testTruffleHog_whenLogsMessageHasBatchedLines_storeEachLineOnce(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
) -> None:
    """The log collector joins up to 500 device log lines in one message; each
    line is stored on its own in the logs set, so duplicate lines are kept once."""
    msg = message.Message.from_data(
        selector="v3.capture.logs",
        data={"message": "app started\nuser logged in\napp started"},
    )

    trufflehog_agent_file.process(msg)

    assert agent_persist_mock[trufflehog_agent.LOGS_SET_KEY] == {
        b'{"line": "app started"}',
        b'{"line": "user logged in"}',
    }


def testTruffleHog_whenLogsMessageTriggersTwoScans_reportsBothScans(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """When one message fills the logs set twice, the findings of both scans are reported."""
    mocker.patch("agent.trufflehog_agent.MAX_LOGS_BATCH_SIZE", 2)
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,"Raw":"secret","Redacted":"secret","DetectorName":"test"}\n',
    )
    msg = message.Message.from_data(
        selector="v3.capture.logs",
        data={"message": "line 1\nline 2\nline 3\nline 4"},
    )

    trufflehog_agent_file.process(msg)

    reported_logs = [
        set(vuln.data["vulnerability_location"]["metadata"][0]["value"].split("\n"))
        for vuln in agent_mock
    ]
    assert all(vuln.selector == "v3.report.vulnerability" for vuln in agent_mock)
    assert reported_logs == [{"line 1", "line 2"}, {"line 3", "line 4"}]


@pytest.mark.parametrize(
    ("app_metadata", "expected_asset"),
    [
        (
            {"android_metadata": {"package_name": "com.example.app"}},
            {"android_store": {"package_name": "com.example.app"}},
        ),
        (
            {"ios_metadata": {"bundle_id": "com.example.app"}},
            {"ios_store": {"bundle_id": "com.example.app"}},
        ),
        (
            {"harmonyos_metadata": {"bundle_name": "com.example.app"}},
            {"harmonyos_store": {"bundle_name": "com.example.app"}},
        ),
    ],
)
def testTruffleHog_whenLogsMessageNamesTheApp_reportsTheSecretOnTheApp(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
    app_metadata: dict[str, dict[str, str]],
    expected_asset: dict[str, dict[str, str]],
) -> None:
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,"Raw":"secret","Redacted":"secret","DetectorName":"test"}\n',
    )
    logs_message = message.Message.from_data(
        selector="v3.capture.logs",
        data={"message": "token=secret", **app_metadata},
    )
    scan_done_message = message.Message.from_data(
        selector="v3.report.event.scan.done", data={}
    )

    trufflehog_agent_file.process(logs_message)
    trufflehog_agent_file.process(scan_done_message)

    assert len(agent_mock) == 1
    assert agent_mock[0].data["vulnerability_location"] == {
        **expected_asset,
        "metadata": [{"type": "LOG", "value": "token=secret"}],
    }


def testTruffleHog_whenLogsMessageHasNoApp_reportsTheSecretWithoutAsset(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,"Raw":"secret","Redacted":"secret","DetectorName":"test"}\n',
    )
    logs_message = message.Message.from_data(
        selector="v3.capture.logs", data={"message": "token=secret"}
    )
    scan_done_message = message.Message.from_data(
        selector="v3.report.event.scan.done", data={}
    )

    trufflehog_agent_file.process(logs_message)
    trufflehog_agent_file.process(scan_done_message)

    assert len(agent_mock) == 1
    assert agent_mock[0].data["vulnerability_location"] == {
        "metadata": [{"type": "LOG", "value": "token=secret"}]
    }


def testTruffleHog_whenBatchHoldsLinesOfTwoApps_reportsEachSecretOnItsApp(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,"Raw":"secret","Redacted":"secret","DetectorName":"test"}\n',
    )
    android_message = message.Message.from_data(
        selector="v3.capture.logs",
        data={
            "message": "android token=secret",
            "android_metadata": {"package_name": "com.example.android"},
        },
    )
    ios_message = message.Message.from_data(
        selector="v3.capture.logs",
        data={
            "message": "ios token=secret",
            "ios_metadata": {"bundle_id": "com.example.ios"},
        },
    )
    scan_done_message = message.Message.from_data(
        selector="v3.report.event.scan.done", data={}
    )

    trufflehog_agent_file.process(android_message)
    trufflehog_agent_file.process(ios_message)
    trufflehog_agent_file.process(scan_done_message)

    locations = sorted(
        (vuln.data["vulnerability_location"] for vuln in agent_mock),
        key=lambda location: location["metadata"][0]["value"],
    )
    assert locations == [
        {
            "android_store": {"package_name": "com.example.android"},
            "metadata": [{"type": "LOG", "value": "android token=secret"}],
        },
        {
            "ios_store": {"bundle_id": "com.example.ios"},
            "metadata": [{"type": "LOG", "value": "ios token=secret"}],
        },
    ]


def testTruffleHog_whenSameSecretInTwoLogBatches_reportsItWithOneDna(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, set[bytes]],
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.trufflehog_agent.MAX_LOGS_BATCH_SIZE", 2)
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,"Raw":"secret","Redacted":"secret","DetectorName":"test"}\n',
    )
    logs_message = message.Message.from_data(
        selector="v3.capture.logs",
        data={
            "message": "10:00 token=secret\n10:00 app started\n"
            "10:05 token=secret\n10:05 user logged in",
            "android_metadata": {"package_name": "com.example.app"},
        },
    )

    trufflehog_agent_file.process(logs_message)

    assert len(agent_mock) == 2
    assert (
        agent_mock[0].data["vulnerability_location"]["metadata"]
        != agent_mock[1].data["vulnerability_location"]["metadata"]
    )
    assert agent_mock[0].data["dna"] == agent_mock[1].data["dna"]
    assert (
        agent_mock[0].data["dna"]
        == '{"location": {"android_store": {"package_name": "com.example.app"}, "metadata": []}, "secret_token": "secret", "title": "Secret information stored in the application"}'
    )


def testSubprocessParameter_whenProcessingRequestResponse_beValid(
    scan_message_request_response: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )

    trufflehog_agent_file.process(scan_message_request_response)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "filesystem"
    assert args[3] == "--json"


def testSubprocessParameter_whenProcessingLink_beValid(
    scan_message_gihub_without_key: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )

    trufflehog_agent_file.process(scan_message_gihub_without_key)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "git"
    assert args[3] == "--json"


def testSubprocessParameter_whenProcessingRepository_beValid(
    repository_asset_message: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_directory = "repo_a1a10cdbc6551ba359169a3033f193b7f8c1b95d"
    asset_path = shared_code_path / asset_directory
    asset_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))

    trufflehog_agent_file.process(repository_asset_message)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "filesystem"
    assert args[2] == str(asset_path)
    assert args[3] == "--json"


def testSubprocessParameter_whenProcessingInvalidGitLink_beValid(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Verifies that `run_scanner` method of `TruffleHogAgent` is not called when processing an invalid git link."""
    subprocess_check_output_mock = mocker.patch(
        "agent.trufflehog_agent.TruffleHogAgent.run_scanner", return_value=None
    )
    invalid_gi_link_message = message.Message.from_data(
        selector="v3.asset.link",
        data={"url": "https://mykillers.com/mykillers/will/not..."},
    )
    trufflehog_agent_file.process(invalid_gi_link_message)

    assert subprocess_check_output_mock.call_count == 0


def testTrufflehog_whenProcessingVerifiedAndUnverifiedSecrets_shouldReportOnlyVerifiedVulns(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={"content": b"some file content", "path": "magic_is_real.js"},
    )
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com"}',
    )
    trufflehog_agent_file.process(msg)
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":false,'
        b'"Raw":"plain_secret",'
        b'"Redacted":"plain*secret"}',
    )
    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["dna"]
        == '{"secret_token": "https://admin:admin@the-internet.herokuapp.com", "title": "Secret information stored in the application"}'
    )
    assert agent_mock[0].data.get("risk_rating") == "HIGH"
    assert (
        "Secret `https://admin:admin@the-internet.herokuapp.com` found in file `magic_is_real.js`."
        == agent_mock[0].data.get("technical_detail")
    )


def testAgent_whenFileTypeIsUnrelated_skipIt(
    apk_message_file: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """test that unrelated files are skipped."""
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")

    trufflehog_agent_file.process(apk_message_file)

    assert len(agent_mock) == 0
    assert subprocess_mock.call_count == 0


def testTrufflehog_whenProcessingSecrets_shouldLogNonCriticalMessagesAtDebugLeve(
    scan_message_file: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that non-critical messages are logged at debug level."""

    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Git":{"commit":"77b2a3e56973785a52ba4ae4b8dac61d4bac016f",'
        b'"file":"keys","email":"counter 003ccounter@counters-MacBook-Air.local003e",'
        b'"repository":"https://github.com/trufflesecurity/test_keys","timestamp":"2022-06-16 10:27:56 -0700"'
        b',"line":3}}},"SourceID":0,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":17,'
        b'"DetectorName":"URI","DecoderName":"BASE64","Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com",'
        b'"ExtraData":null,"StructuredData":null}',
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={"content": b"some file content"},
    )
    logging.getLogger().setLevel(logging.DEBUG)

    trufflehog_agent_file.process(msg)

    for record in caplog.records:
        if (
            "Processing input and Starting trufflehog." in record.message
            or "Parsing trufflehog output." in record.message
        ):
            assert record.levelname == "DEBUG"


def testTruffleHog_whenFileHasFindingAndIosFile_reportVulnerabilitiesWithIosAssetMetadata(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Ensure the reported vulnerability contains metadata about the exact file & the iOS asset information."""

    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Git":{"commit":"77b2a3e56973785a52ba4ae4b8dac61d4bac016f",'
        b'"file":"keys","email":"counter 003ccounter@counters-MacBook-Air.local003e",'
        b'"repository":"https://github.com/trufflesecurity/test_keys","timestamp":"2022-06-16 10:27:56 -0700"'
        b',"line":3}}},"SourceID":0,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":17,'
        b'"DetectorName":"URI","DecoderName":"BASE64","Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com",'
        b'"ExtraData":null,"StructuredData":null}',
    )
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "/tmp/path/file.txt",
            "ios_metadata": {"bundle_id": "a.b.c"},
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["dna"]
        == '{"location": {"ios_store": {"bundle_id": "a.b.c"}, "metadata": [{"type": "FILE_PATH", "value": "/tmp/path/file.txt"}]}, "secret_token": "https://admin:admin@the-internet.herokuapp.com", "title": "Secret information stored in the application"}'
    )
    assert agent_mock[0].selector == "v3.report.vulnerability"
    vulnerability = agent_mock[0].data
    assert vulnerability["technical_detail"] is not None
    assert (
        "Secret `https://admin:admin@the-internet.herokuapp.com` of type `URI` found"
        in vulnerability["technical_detail"]
    )
    assert vulnerability["risk_rating"] == "HIGH"
    assert vulnerability["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vulnerability["vulnerability_location"]["metadata"][0]["value"]
        == "/tmp/path/file.txt"
    )
    assert vulnerability["vulnerability_location"]["ios_store"] is not None
    assert vulnerability["vulnerability_location"]["ios_store"]["bundle_id"] == "a.b.c"


def testTruffleHog_whenFileHasFindingAndHarmonyOSFile_reportVulnerabilitiesWithHarmonyOSAssetMetadata(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    harmonyos_scan_message_file: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Ensure the reported vulnerability contains metadata about the exact file & the HarmonyOS asset information."""

    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Git":{"commit":"77b2a3e56973785a52ba4ae4b8dac61d4bac016f",'
        b'"file":"keys","email":"counter 003ccounter@counters-MacBook-Air.local003e",'
        b'"repository":"https://github.com/trufflesecurity/test_keys","timestamp":"2022-06-16 10:27:56 -0700"'
        b',"line":3}}},"SourceID":0,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":17,'
        b'"DetectorName":"URI","DecoderName":"BASE64","Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com",'
        b'"ExtraData":null,"StructuredData":null}',
    )

    trufflehog_agent_file.process(harmonyos_scan_message_file)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["dna"]
        == '{"location": {"harmonyos_store": {"bundle_name": "a.b.c"}, "metadata": [{"type": "FILE_PATH", "value": "/tmp/path/file.txt"}]}, "secret_token": "https://admin:admin@the-internet.herokuapp.com", "title": "Secret information stored in the application"}'
    )
    assert agent_mock[0].selector == "v3.report.vulnerability"
    vulnerability = agent_mock[0].data
    assert vulnerability["technical_detail"] is not None
    assert (
        "Secret `https://admin:admin@the-internet.herokuapp.com` of type `URI` found"
        in vulnerability["technical_detail"]
    )
    assert vulnerability["risk_rating"] == "HIGH"
    assert vulnerability["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vulnerability["vulnerability_location"]["metadata"][0]["value"]
        == "/tmp/path/file.txt"
    )
    assert vulnerability["vulnerability_location"]["harmonyos_store"] is not None
    assert (
        vulnerability["vulnerability_location"]["harmonyos_store"]["bundle_name"]
        == "a.b.c"
    )


def testTrufflehog_whenLinkdAndUnverifiedSecrets_shouldReportOnlyVerifiedVulns(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    msg = message.Message.from_data(
        selector="v3.asset.link",
        data={"url": "http://example.com/test"},
    )
    mocker.patch("agent.input_type_handler.get_link_type", return_value="git")
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com"}',
    )

    trufflehog_agent_file.process(msg)

    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":false,'
        b'"Raw":"plain_secret",'
        b'"Redacted":"plain*secret"}',
    )
    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 1
    assert (
        agent_mock[0].data["dna"]
        == '{"location": {"domain_name": {"name": "example.com"}, "metadata": [{"type": "URL", "value": "http://example.com/test"}]}, "secret_token": "https://admin:admin@the-internet.herokuapp.com", "title": "Secret information stored in the application"}'
    )


def testTrufflehog_whenLogsMessageAndUnverifiedSecrets_shouldReportOnlyVerifiedVulns(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    log_contents: list[message.Message],
) -> None:
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"Verified":true,'
        b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com"}',
    )

    for log_content_message in log_contents:
        trufflehog_agent_file.process(log_content_message)
    msg = message.Message.from_data(
        selector="v3.report.event.scan.done",
        data={},
    )
    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 12
    assert "https://admin:admin@the-internet.herokuapp.com" in agent_mock[0].data["dna"]
    assert "https://admin:admin@the-internet.herokuapp.com" in agent_mock[1].data["dna"]


def testTruffleHog_whenFileHasBlackListedPath_skipProcessing(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    agent_mock: list[message.Message],
) -> None:
    """Ensure that we skip blacklisted path files."""
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={
            "content": b"some file content",
            "path": "/tmp/res/drawable/file.txt",
            "ios_metadata": {"bundle_id": "a.b.c"},
        },
    )

    trufflehog_agent_file.process(msg)

    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryHasFinding_reportVulnerabilitiesWithRepositoryMetadata(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    repository_asset_message: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure repository assets emit vulnerabilities with repository location."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_directory = "repo_a1a10cdbc6551ba359169a3033f193b7f8c1b95d"
    asset_path = shared_code_path / asset_directory
    secret_file_path = asset_path / "src" / "secrets.env"
    secret_file_path.parent.mkdir(parents=True)
    secret_file_path.write_text("SECRET=value", encoding="utf-8")

    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Filesystem":{"file":"'
        + str(secret_file_path).encode()
        + b'"}}},"DetectorName":"URI","Verified":true,'
        + b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com"}',
    )

    trufflehog_agent_file.process(repository_asset_message)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    vulnerability = agent_mock[0].data
    assert vulnerability["risk_rating"] == "HIGH"
    assert vulnerability["vulnerability_location"]["repository"] == {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
        "provider": "GITHUB",
    }
    assert vulnerability["vulnerability_location"]["metadata"] == [
        {"type": "FILE_PATH", "value": "src/secrets.env"}
    ]


def testSubprocessParameter_whenProcessingRepositoryArchive_beValid(
    repository_archive_asset_message: message.Message,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure a repository archive asset is scanned from its extracted asset directory."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_directory = "cc3714"
    asset_path = shared_code_path / asset_directory
    asset_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))

    trufflehog_agent_file.process(repository_archive_asset_message)
    args = subprocess_check_output_mock.call_args[0][0]

    assert len(args) == 4
    assert args[0] == "trufflehog"
    assert args[1] == "filesystem"
    assert args[2] == str(asset_path)
    assert args[3] == "--json"


def testTruffleHog_whenRepositoryArchiveHasFinding_reportVulnerabilitiesWithRepositoryArchiveMetadata(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    repository_archive_asset_message: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """Ensure repository archive assets emit vulnerabilities with a repository archive location."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    asset_directory = "cc3714"
    asset_path = shared_code_path / asset_directory
    secret_file_path = asset_path / "src" / "secrets.env"
    secret_file_path.parent.mkdir(parents=True)
    secret_file_path.write_text("SECRET=value", encoding="utf-8")

    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    mocker.patch(
        "subprocess.check_output",
        return_value=b'{"SourceMetadata":{"Data":{"Filesystem":{"file":"'
        + str(secret_file_path).encode()
        + b'"}}},"DetectorName":"URI","Verified":true,'
        + b'"Raw":"https://admin:admin@the-internet.herokuapp.com",'
        b'"Redacted":"https://********:********@the-internet.herokuapp.com"}',
    )

    trufflehog_agent_file.process(repository_archive_asset_message)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    vulnerability = agent_mock[0].data
    assert vulnerability["risk_rating"] == "HIGH"
    assert vulnerability["vulnerability_location"]["repository_archive"] == {
        "content_url": "https://example.com/uploads/cc3714/archive/main.zip"
    }
    assert vulnerability["vulnerability_location"].get("repository") is None
    assert vulnerability["vulnerability_location"]["metadata"] == [
        {"type": "FILE_PATH", "value": "src/secrets.env"}
    ]


def testTruffleHog_whenRepositoryArchiveHasNoContentUrl_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    repository_archive_asset_message_without_content_url: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """A malformed archive message without a `content_url` cannot identify the asset,
    so the scan is skipped entirely instead of falling back to the shared `/code` root."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")

    trufflehog_agent_file.process(repository_archive_asset_message_without_content_url)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryAssetMissingCommitHash_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """A repository asset missing its commit hash cannot identify the asset directory,
    so the scan is skipped instead of scanning the shared `/code` root."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryAssetMissingRepositoryUrl_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """A repository asset missing its repository_url cannot identify the asset
    directory, so the scan is skipped instead of scanning the shared `/code` root."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "commit_hash": "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryAssetHasEmptyCommitHash_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """An empty commit_hash is treated like a missing one and the scan is skipped."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": "",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


@pytest.mark.parametrize(
    "repository_url", ["", "/", "https://github.com/", "https://github.com/user/.git"]
)
def testTruffleHog_whenRepositoryUrlYieldsNoRepositoryName_skipsScan(
    repository_url: str,
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """Repository URLs with no usable repository name are refused before scanning."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": repository_url,
            "commit_hash": "abc123",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryArchiveHasEmptyContentUrl_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """An empty content_url is treated like a missing one and the scan is skipped."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={"content_url": ""},
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenAssetDirectorySymlinkEscapesCode_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """An asset directory that is a symlink escaping the shared code path is refused."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    outside_path = tmp_path / "outside"
    outside_path.mkdir()
    # `repo_abc` looks like a valid asset directory but points outside `/code`.
    (shared_code_path / "repo_abc").symlink_to(outside_path)
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": "abc",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenAssetDirectorySymlinkToCodeRoot_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """An asset directory symlinked to the shared code root would scan every asset
    and is refused: the resolved path must be a strict descendant of `/code`."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    (shared_code_path / "repo_abc").symlink_to(shared_code_path)
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": "abc",
            "provider": "GITHUB",
        },
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenRepositoryArchiveHasMalformedContentUrl_skipsScan(
    trufflehog_agent_file: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    tmp_path: pathlib.Path,
) -> None:
    """A repository archive whose `content_url` has no `uploads` segment cannot
    identify the asset directory, so the scan is skipped instead of scanning the
    shared `/code` root or an unrelated directory."""
    shared_code_path = tmp_path / "code"
    shared_code_path.mkdir()
    mocker.patch("agent.trufflehog_agent.ASSETS_CODE_PATH", str(shared_code_path))
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={"content_url": "https://example.com/archives/abc-123"},
    )

    trufflehog_agent_file.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenFilePathIsExcluded_notProcessMessage(
    trufflehog_agent_file_with_exclude_path_regexes: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A file whose path matches an exclude pattern is skipped: no scan, no emitted message."""
    subprocess_mock = mocker.patch("subprocess.check_output")
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={"content": b"some file content", "path": "/workspace/file.txt"},
    )

    trufflehog_agent_file_with_exclude_path_regexes.process(msg)

    assert subprocess_mock.call_count == 0
    assert len(agent_mock) == 0


def testTruffleHog_whenFilePathIsNotExcluded_processMessage(
    trufflehog_agent_file_with_exclude_path_regexes: trufflehog_agent.TruffleHogAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A file whose path does not match any exclude pattern is scanned normally."""
    subprocess_mock = mocker.patch("subprocess.check_output", return_value=b"")
    msg = message.Message.from_data(
        selector="v3.asset.file",
        data={"content": b"some file content", "path": "/tmp/file.txt"},
    )

    trufflehog_agent_file_with_exclude_path_regexes.process(msg)

    assert subprocess_mock.call_count == 1


def testTrufflehog_whenLinkInScopeUrlsRegex_scansLink(
    scan_message_gihub_without_key: message.Message,
    trufflehog_agent_with_scope_factory: Callable[
        [str], trufflehog_agent.TruffleHogAgent
    ],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Git links inside the URL scope are scanned."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    agent = trufflehog_agent_with_scope_factory(
        r"https://github\.com/trufflesecurity/.*"
    )

    agent.process(scan_message_gihub_without_key)

    assert subprocess_check_output_mock.call_count == 1


def testTrufflehog_whenLinkOutOfScopeUrlsRegex_doesNotScanNorReportLink(
    scan_message_gihub_without_key: message.Message,
    trufflehog_agent_with_scope_factory: Callable[
        [str], trufflehog_agent.TruffleHogAgent
    ],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Git links outside the URL scope are neither cloned nor reported."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    agent = trufflehog_agent_with_scope_factory(r"https://example\.com.*")

    agent.process(scan_message_gihub_without_key)

    assert subprocess_check_output_mock.call_count == 0
    assert len(agent_mock) == 0


def testTrufflehog_whenScopeUrlsRegexInvalid_doesNotScanLink(
    trufflehog_agent_with_scope_factory: Callable[
        [str], trufflehog_agent.TruffleHogAgent
    ],
    scan_message_gihub_without_key: message.Message,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """An invalid scope regex skips links instead of crashing the agent."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    agent = trufflehog_agent_with_scope_factory("https://(github.com")

    agent.process(scan_message_gihub_without_key)

    assert subprocess_check_output_mock.call_count == 0


def testTrufflehog_whenFileWithScopeUrlsRegex_scansFile(
    trufflehog_agent_with_scope_factory: Callable[
        [str], trufflehog_agent.TruffleHogAgent
    ],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """The URL scope does not apply to files, which have no URL."""
    subprocess_check_output_mock = mocker.patch(
        "subprocess.check_output", return_value=b""
    )
    agent = trufflehog_agent_with_scope_factory(r"https://example\.com.*")

    agent.process(scan_message_file)

    assert subprocess_check_output_mock.call_count == 1
