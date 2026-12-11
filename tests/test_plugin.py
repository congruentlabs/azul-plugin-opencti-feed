import json
import tempfile
import unittest
from unittest import mock

import pendulum
import pytest

azm = pytest.importorskip("azul_bedrock.models_network", exc_type=ImportError)
azul_runner = pytest.importorskip("azul_runner", exc_type=ImportError)
azr_settings = azul_runner.settings

from azul_plugin_opencti_feed.main import AzulPluginOpenCTIFeed, main
from azul_plugin_opencti_feed.opencti import OpenCTIIndicator


TIME_NOW = pendulum.datetime(2026, 5, 21, 7, 0, 0, tz=pendulum.UTC)


def _now(*args, **kwargs):
    return TIME_NOW


class PluginTests(unittest.TestCase):
    def create_plugin(self, **overrides):
        cfg = {
            "opencti_url": "https://opencti.example",
            "opencti_token": "test-token",
            "request_timeout": 5,
            "api_retry_count": 0,
            "page_size": 10,
            "state_directory": tempfile.mkdtemp(),
            **overrides,
        }
        return AzulPluginOpenCTIFeed(azr_settings.parse_config(AzulPluginOpenCTIFeed, cfg))

    def compare_model(self, model, expected):
        actual = json.loads(model.model_dump_json(exclude_defaults=True))
        assert actual == expected

    @mock.patch("pendulum.now", _now)
    def test_gen_indicator_event_maps_opencti_indicator_like_report_feeds(self):
        plugin = self.create_plugin()
        author = {"category": "plugin", "name": "OpenCTIFeed-OpenCTI", "version": plugin.VERSION}
        indicator = OpenCTIIndicator(
            id="indicator--1",
            name="Known malware",
            description="A sample indicator",
            pattern="[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']",
            sha256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            sha1="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            md5="cccccccccccccccccccccccccccccccc",
            score=90,
            confidence=75,
            labels=["malware"],
            external_references=["report: https://example.test/report"],
            updated_at="2026-01-02T00:00:00.000Z",
        )

        event = plugin._gen_indicator_event(indicator)

        self.compare_model(
            event,
            {
                "model_version": azm.CURRENT_MODEL_VERSION,
                "kafka_key": "opencti-feed-placeholder",
                "action": "mapped",
                "timestamp": "2026-05-21T07:00:00+00:00",
                "author": author,
                "entity": {
                    "md5": "cccccccccccccccccccccccccccccccc",
                    "sha1": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "features": [
                        {"name": "cti_confidence", "type": "integer", "value": "75"},
                        {"name": "cti_description", "type": "string", "value": "A sample indicator"},
                        {
                            "name": "cti_external_reference",
                            "type": "string",
                            "value": "report: https://example.test/report",
                        },
                        {"name": "cti_indicator_id", "type": "string", "value": "indicator--1"},
                        {"name": "cti_indicator_name", "type": "string", "value": "Known malware"},
                        {
                            "name": "cti_indicator_pattern",
                            "type": "string",
                            "value": "[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']",
                        },
                        {"name": "cti_label", "type": "string", "value": "malware"},
                        {"name": "cti_score", "type": "integer", "value": "90"},
                    ],
                },
                "source": {
                    "name": "opencti",
                    "path": [
                        {
                            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "action": "mapped",
                            "timestamp": "2026-05-21T07:00:00+00:00",
                            "author": author,
                        }
                    ],
                    "timestamp": "2026-05-21T07:00:00+00:00",
                    "security": "OFFICIAL",
                    "references": {
                        "opencti_indicator_id": "indicator--1",
                        "opencti_url": "https://opencti.example",
                    },
                },
                "dequeued": (
                    "opencti-feed.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
                    f"OpenCTIFeed-OpenCTI.{plugin.VERSION}.2026-05-21T07:00:00Z"
                ),
            },
        )


def test_cli_resumes_feed_and_submits_azul_events(httpx_mock, monkeypatch, tmp_path):
    sha256 = "a" * 64
    last_update = "2026-01-01T00:00:00.000Z"
    indicator_update = "2026-01-02T00:00:00.000Z"
    state_path = tmp_path / "OpenCTI"
    state_path.write_text(last_update, encoding="utf-8")
    monkeypatch.setattr(
        "sys.argv",
        [
            "azul-plugin-opencti-feed",
            "--server",
            "https://azul.example",
            "-c",
            "opencti_url",
            "https://opencti.example",
            "-c",
            "opencti_token",
            "test-token",
            "-c",
            "state_directory",
            str(tmp_path),
        ],
    )

    dispatcher_response = {"total_ok": 1, "total_failures": 0, "failures": []}
    dispatcher_url = "https://azul.example/api/v2/event"
    httpx_mock.add_response(
        method="POST", url=f"{dispatcher_url}?avro-format=false&model=plugin", json=dispatcher_response
    )
    indicators = [
        {
            "id": "indicator--1",
            "name": "Known malware",
            "pattern": f"[file:hashes.'SHA-256' = '{sha256}']",
            "updated_at": indicator_update,
            "objectLabel": [{"value": "malware"}],
        },
        {
            "id": "indicator--2",
            "name": "MD5 only",
            "pattern": "[file:hashes.MD5 = 'cccccccccccccccccccccccccccccccc']",
            "updated_at": "2026-01-03T00:00:00.000Z",
        },
    ]
    httpx_mock.add_response(
        method="POST",
        url="https://opencti.example/graphql",
        json={
            "data": {
                "indicators": {
                    "pageInfo": {"hasNextPage": False, "endCursor": "cursor-2"},
                    "edges": [{"node": indicator} for indicator in indicators],
                }
            }
        },
    )
    httpx_mock.add_response(
        method="POST", url=f"{dispatcher_url}?avro-format=false&model=status", json=dispatcher_response
    )

    main()

    registration_request, feed_request, status_request = httpx_mock.get_requests()
    registrations = [azm.PluginEvent.model_validate(event) for event in json.loads(registration_request.content)]
    filters = json.loads(feed_request.content)["variables"]["filters"]["filters"]
    assert filters[0]["values"] == [last_update]
    (status,) = json.loads(status_request.content)
    status_event = azm.StatusEvent.model_validate(status)
    assert status_event.author in [event.author for event in registrations]
    assert status_event.entity.status == azm.StatusEnum.COMPLETED
    (result,) = status_event.entity.results
    assert result.action == azm.BinaryAction.Mapped
    assert result.entity.sha256 == sha256
    assert state_path.read_text(encoding="utf-8") == indicator_update
