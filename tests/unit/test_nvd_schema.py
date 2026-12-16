import asyncio
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.routing import serialize_response
from fastapi.utils import create_response_field

from common.models.cve import CveItem
from common.models.cve_history import CveHistoryItem
from web.models.search import CveOutput


def record(**fields):
    return {
        "id": "CVE-2099-0001",
        "published": "2099-01-01T00:00:00Z",
        "lastModified": "2099-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": "Synthetic schema fixture"}],
        "references": [],
        **fields,
    }


def test_search_response_preserves_nvd_enrichment():
    cve = record(
        metrics={
            "ssvcV203": [{
                "source": "00000000-0000-0000-0000-000000000001",
                "ssvcData": {
                    "timestamp": "2099-01-02T00:00:00Z",
                    "id": "CVE-2099-0001",
                    "options": [
                        {"exploitation": "none"},
                        {"automatable": "no"},
                        {"technicalImpact": "partial"},
                    ],
                    "role": "CISA Coordinator",
                    "version": "2.0.3",
                },
            }],
            "epss": {"score": 0.1},
        },
        affected=[{
            "source": "example.invalid",
            "affectedData": [{
                "vendor": "Example",
                "product": "Widget",
                "packageURL": "pkg:pypi/widget",
                "defaultStatus": "unknown",
                "versions": [{
                    "version": "1.0", "lessThanOrEqual": "1.2",
                    "versionType": "semver", "status": "affected",
                    "changes": [{"at": "1.1", "status": "unaffected"}],
                }],
            }],
        }],
        cveTags=[{"sourceIdentifier": "example.invalid", "tags": ["disputed"]}],
        configurations=[{"operator": "OR"}],
    )
    payload = asyncio.run(serialize_response(
        field=create_response_field("CVE search response", CveOutput),
        response_content={"search": {}, "result": [cve]},
        exclude_unset=True,
    ))
    output = payload["result"][0]
    for key in ("metrics", "affected", "configurations", "cveTags"):
        assert output[key] == cve[key]


def test_missing_enrichment_is_not_fabricated():
    parsed = CveItem.parse_obj(record()).dict(exclude_unset=True)
    assert not {"affected", "metrics", "configurations", "cveTags"} & parsed.keys()


@pytest.mark.parametrize("metrics", [{}, {"metrics": None}, {"metrics": {"ssvcV203": []}}])
def test_loader_adds_epss_without_dropping_enrichment(monkeypatch, metrics):
    path = Path(__file__).resolve().parents[2] / "src" / "load"
    loader = SourceFileLoader("fastcve_loader", str(path))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    monkeypatch.setattr(
        module, "fetch_epss_data", lambda *_args, **_kw: {"CVE-2099-0001": (0.25, 0.75, "2099-01-02")}
    )
    monkeypatch.setattr(module, "save_vuln_cpes_data", lambda *_args: None)

    cve = record(**metrics)
    db = MagicMock()
    session = db.__enter__.return_value
    module.save_cve_data(SimpleNamespace(db=db), {
        "startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": cve}],
    })
    persisted = session.execute.call_args.args[0].compile().params["data_m0"]
    assert persisted["metrics"]["epss"]["score"] == 0.25
    if metrics.get("metrics") is not None:
        assert persisted["metrics"]["ssvcV203"] == []


@pytest.mark.parametrize("detail", [
    {"type": "Affected", "newValue": "https://example.invalid/cve.json"},
    {"type": "Affected", "newValue": {"affectedData": []}},
])
def test_history_accepts_both_reference_and_embedded_value(detail):
    parsed = CveHistoryItem.parse_obj({
        "cveId": "CVE-2099-0001",
        "cveChangeId": "change-1",
        "eventName": "CVE Modified",
        "created": "2099-01-02T00:00:00Z",
        "details": [detail],
    })
    assert parsed.details[0].dict(exclude_unset=True) == detail
