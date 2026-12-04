"""Regression tests for the live lure framework fixes.

Covers the bugs fixed on the live path: dry-run safety, the generator crash /
return type, the OSINT import NameErrors, and the Jev integration (mock)."""

from __future__ import annotations

import pytest

from nymbric.integrations.jev import Choice, MockJevClient, Noul, Score, build_jev_client
from nymbric.lures.real.analyzer import JevContextAnalyzer
from nymbric.lures.real.generator import LureArtifact, LureGenerator
from nymbric.tools.deliverer.transport.email import EmailTransport
from nymbric.tools.osint import scraper
from nymbric.tools.osint.aggregator import AggregatedEvidence


# -- dry-run safety --------------------------------------------------------
def test_send_dry_run_is_default_and_never_connects(monkeypatch):
    t = EmailTransport()

    def _boom(self):
        raise AssertionError("connect() must not be called during a dry run")

    monkeypatch.setattr(EmailTransport, "connect", _boom)
    result = t.send(recipient="v@example.com", subject="s", body="b")  # default dry_run=True
    assert result.success is True
    assert result.message_id == "DRY-RUN"


def test_send_batch_dry_run_default(monkeypatch):
    t = EmailTransport()
    monkeypatch.setattr(EmailTransport, "connect", lambda self: (_ for _ in ()).throw(AssertionError("no connect")))
    results = t.send_batch(recipients=["a@example.com", "b@example.com"], subject="s", body="b")
    assert [r.message_id for r in results] == ["DRY-RUN", "DRY-RUN"]


def test_live_send_requires_connect(monkeypatch):
    t = EmailTransport()
    called = {"connect": False}

    def _mark(self):
        called["connect"] = True
        raise RuntimeError("stop before real network")

    monkeypatch.setattr(EmailTransport, "connect", _mark)
    result = t.send(recipient="v@example.com", subject="s", body="b", dry_run=False)
    assert called["connect"] is True
    assert result.success is False  # error is caught and reported, not raised


def test_plain_auth_without_credentials_is_noop():
    t = EmailTransport()  # no creds

    class _Srv:
        def login(self, *a):
            raise AssertionError("login must not be called without credentials")

    t._authenticate_plain(_Srv())  # should simply return


# -- generator fixes -------------------------------------------------------
def test_generate_without_link_url_does_not_crash():
    lures = LureGenerator().generate(target_name="John Doe", target_email="john@example.com")
    assert isinstance(lures, list) and len(lures) == 1
    assert isinstance(lures[0], LureArtifact)
    assert lures[0].link_url  # default link url was filled from the lure id


def test_generate_all_returns_flat_list_of_artifacts():
    lures = LureGenerator().generate_all(target_name="Jane", link_url="https://example.com/x")
    assert len(lures) == 6
    assert all(isinstance(a, LureArtifact) for a in lures)


# -- OSINT import regressions ----------------------------------------------
def test_scraper_social_links_no_nameerror():
    # Previously raised NameError: name 're' is not defined.
    out = scraper.extract_social_links_from_html('<a href="https://github.com/x">x</a>')
    assert isinstance(out, dict)


def test_aggregator_with_document_no_nameerror():
    # Previously raised NameError: name 'json' is not defined.
    items = AggregatedEvidence(target_name="X", target_documents=[{"filename": "cv.pdf"}]).to_evidence_items()
    assert len(items) == 2  # name + document


# -- Jev integration (mock) ------------------------------------------------
def test_build_jev_client_defaults_to_mock(monkeypatch):
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    client = build_jev_client()
    assert client.is_mock is True


def test_mock_jev_is_deterministic():
    c = MockJevClient()
    q = {
        "pick": Choice(instructions="x", criteria={"a": "aa", "b": "bb"}),
        "lvl": Score(instructions="y", criteria=["low", "mid", "high"]),
        "tf": Noul(instructions="z"),
    }
    r1 = c.system_one(state="hello", questions=q)
    r2 = c.system_one(state="hello", questions=q)
    assert r1["pick"].choice in {"a", "b"}
    assert r1["pick"].choice == r2["pick"].choice
    assert 0 <= r1["lvl"].score <= 2
    assert 0.0 <= r1["tf"].noul <= 1.0


def test_analyzer_choose_template_returns_valid_template():
    analyzer = JevContextAnalyzer(client=MockJevClient())
    out = analyzer.choose_template({"employer": "Acme", "location": "NYC"})
    from nymbric.lures.real.templates import LURE_TEMPLATES

    assert out["template"] in LURE_TEMPLATES


def test_analyzer_personalization_label():
    analyzer = JevContextAnalyzer(client=MockJevClient())
    out = analyzer.score_personalization("Dear Jane, about your Acme role...", {"employer": "Acme"})
    assert out["label"] in {"generic", "low", "medium", "high"}
    assert 0 <= out["level"] <= 3
