"""
conftest for trufflehog agent tests
"""

import json
import pathlib
import socket
from collections.abc import Callable

import pytest
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions

from agent import trufflehog_agent


def _free_port() -> int:
    """A port no other server is listening on, picked by the OS.

    A random port could already be taken by the health check server of another agent in the same test run.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("", 0))
        port: int = sock.getsockname()[1]
        return port


@pytest.fixture
def scan_message_file() -> message.Message:
    """Creates a dummy message of type v3.asset.file to be used by the agent for testing purposes."""
    selector = "v3.asset.file"
    with open("./tests/keys", "rb") as infile:
        msg_data = {"content": infile.read()}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_gihub_without_key() -> message.Message:
    """Creates a dummy message of type v3.asset.link to be used by the agent for testing purposes."""
    selector = "v3.asset.link"
    msg_data = {"url": "https://github.com/trufflesecurity/test_keys.git"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_asset_message() -> message.Message:
    """Creates a repository asset message for shared-volume repository scanning."""
    selector = "v3.asset.repository"
    msg_data = {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": "a1a10cdbc6551ba359169a3033f193b7f8c1b95d",
        "provider": "GITHUB",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_archive_asset_message() -> message.Message:
    """Creates a repository archive asset message for shared-volume repository scanning."""
    selector = "v3.asset.file.repository_archive"
    msg_data = {"content_url": "https://example.com/uploads/cc3714/archive/main.zip"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def repository_archive_asset_message_without_content_url() -> message.Message:
    """Creates a malformed repository archive asset message, missing its `content_url`."""
    selector = "v3.asset.file.repository_archive"
    return message.Message.from_data(selector, data={})


@pytest.fixture
def scan_message_logs() -> message.Message:
    """Creates a dummy message of type v3.capture.logs to be used by the agent for testing purposes."""
    selector = "v3.capture.logs"
    msg_data = {
        "message": "03/22 08:51:06 INFO   :.....mailslot_create: creating mailslot for RSVP\
03/22 08:51:06 INFO   :....mailbox_register: mailbox allocated for rsvp\
03/22 08:51:06 INFO   :.....mailslot_create: creating mailslot for RSVP via UDP\
03/22 08:51:06 INFO   :....mailbox_register: mailbox allocated for rsvp-udp\
03/22 08:51:06 TRACE  :..entity_initialize: interface 127.0.0.1, entity for rsvp allocated and initialized\
03/22 08:51:06 INFO   :......mailslot_create: creating socket for querying route\
03/22 08:51:06 INFO   :.....mailbox_register: no mailbox necessary for forward\
03/22 08:51:06 INFO   :......mailslot_create: creating mailslot for route engine - informational socket\
03/22 08:51:06 TRACE  :......mailslot_create: ready to accept informational socket connection\
03/22 08:51:11 INFO   :.....mailbox_register: mailbox allocated for route"
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_request_response() -> message.Message:
    """Creates a dummy message of type v3.asset.link to be used by the agent for testing purposes."""
    selector = "v3.capture.request_response"
    msg_data = {
        "response": {
            "body": b"Lorem Ipsum is simply dummy text of the printing and typesetting industry. Lorem Ipsum \
            has been the industry's standard dummy text ever since the 1500s, when an unknown printer took \
                a galley of type and scrambled it to make a type specimen book."
        },
        "request": {
            "body": b"It has survived not only five centuries, but also the leap into electronic \
            typesetting, remaining essentially unchanged"
        },
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def trufflehog_agent_file(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> trufflehog_agent.TruffleHogAgent:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/trufflehog",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[],
            healthcheck_port=_free_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        agent_object = trufflehog_agent.TruffleHogAgent(definition, settings)
    return agent_object


@pytest.fixture()
def trufflehog_agent_file_with_exclude_path_regexes(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> trufflehog_agent.TruffleHogAgent:
    """TruffleHog agent configured to exclude files under /workspace."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/trufflehog",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="exclude_path_regexes",
                    type="array",
                    value=json.dumps([r"^/workspace(/|$)"]).encode(),
                )
            ],
            healthcheck_port=_free_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        agent_object = trufflehog_agent.TruffleHogAgent(definition, settings)
    return agent_object


@pytest.fixture
def apk_message_file() -> message.Message:
    """Creates a dummy message of type v3.asset.file that wraps an apk file."""
    selector = "v3.asset.file"
    with open("./tests/files/fake.apk", "rb") as infile:
        msg_data = {"content": infile.read(), "path": "tests/files/fake.apk"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def harmonyos_scan_message_file() -> message.Message:
    """Creates a dummy message with HarmonyOS metadata for testing purposes."""
    selector = "v3.asset.file"
    msg_data = {
        "content": b"some file content",
        "path": "/tmp/path/file.txt",
        "harmonyos_metadata": {"bundle_name": "a.b.c"},
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def log_contents() -> list[message.Message]:
    """Creates log content messages."""
    messages = []
    with open("./tests/files/logs.txt", "r") as infile:
        contents = infile.readlines()
        for content in contents:
            messages.append(
                message.Message.from_data(
                    selector="v3.capture.logs",
                    data={"message": content},
                )
            )
    return messages


@pytest.fixture()
def trufflehog_agent_with_scope_factory(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> Callable[[str], trufflehog_agent.TruffleHogAgent]:
    """Returns a builder of TruffleHog agents configured with a given scope URLs regex."""
    del agent_persist_mock

    def _build(scope_urls_regex: str) -> trufflehog_agent.TruffleHogAgent:
        with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
            definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
            settings = runtime_definitions.AgentSettings(
                key="agent/ostorlab/trufflehog",
                bus_url="NA",
                bus_exchange_topic="NA",
                args=[
                    utils_definitions.Arg(
                        name="scope_urls_regex",
                        type="string",
                        value=json.dumps(scope_urls_regex).encode(),
                    )
                ],
                healthcheck_port=_free_port(),
                redis_url="redis://guest:guest@localhost:6379",
            )
            return trufflehog_agent.TruffleHogAgent(definition, settings)

    return _build
