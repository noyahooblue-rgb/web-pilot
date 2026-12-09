"""WB1 / P1-WP2: a readonly recording must reach the target site with zero write requests, also
when the model clicks a control that has no danger word but fires an AJAX write. The login POST
of the credential form stays possible."""

from __future__ import annotations

from pathlib import Path

from web_pilot.credentials import DictCredentialProvider
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.llm import ModelConfig, OpenAICompatClient
from web_pilot.recorder import record_flow
from web_pilot.testsite import FictionalTestSite
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER

_WRITES = ("POST", "PUT", "PATCH", "DELETE")


def _record(tmp_path: Path, site: FictionalTestSite, fake: FakeModelServer, start: str) -> object:
    client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
    return record_flow(
        "只读录制",
        flow_name="wb1-readonly",
        start_url_expr="{input.base_url}" + start,
        sites=["127.0.0.1"],
        level="readonly",
        inputs_schema={"base_url": "string"},
        sample_inputs={"base_url": site.base_url},
        workdir=tmp_path / "rec",
        model_client=client,
        creds=DictCredentialProvider(
            {"demo.username": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
        ),
    )


def test_readonly_recording_sends_no_ajax_write_for_a_harmless_looking_button(
    tmp_path: Path,
) -> None:
    script = [
        make_tool_turn("click", {"ref_id": 1, "intent": "点刷新数据"}),
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        _record(tmp_path, site, fake, "/ajax-write")
        writes = [e for e in site.access_log if e[0] in _WRITES]
        assert writes == [], writes


def test_readonly_recording_still_allows_the_credential_form_login_post(tmp_path: Path) -> None:
    script = [
        make_tool_turn(
            "fill", {"ref_id": 1, "value_expr": "{cred:demo.username}", "intent": "账号"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 2, "value_expr": "{cred:demo.password}", "intent": "口令"}
        ),
        make_tool_turn("click", {"ref_id": 3, "intent": "点登录"}),
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        _record(tmp_path, site, fake, "/login")
        assert ("POST", "/login") in site.access_log
        other_writes = [e for e in site.access_log if e[0] in _WRITES and e != ("POST", "/login")]
        assert other_writes == [], other_writes
