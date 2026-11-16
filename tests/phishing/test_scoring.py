from __future__ import annotations

import re
from pathlib import Path

import pytest

from soc_toolkit.common import mitre
from soc_toolkit.phishing import scoring
from soc_toolkit.phishing.scoring import WEIGHTS, Category, Reason, RiskLevel, assess, level_for

from helpers import REPO_ROOT


def reason(code: str, evidence: str = "") -> Reason:
    return Reason(code, Category.LINK, "msg", evidence, (mitre.PHISHING_LINK,))


def test_same_code_counts_once() -> None:
    result = assess([reason("url_ip", "a"), reason("url_ip", "b"), reason("url_ip", "a")])
    assert result.score == WEIGHTS["url_ip"]
    [finding] = result.findings
    assert finding.evidence == ["a", "b"]
    assert finding.occurrences == 3


def test_score_is_capped_and_sorted() -> None:
    codes = ["url_lookalike", "url_numeric_ip", "attachment_rtlo", "dmarc_fail", "url_ip"]
    result = assess([reason(c) for c in codes])
    assert result.score == 100
    assert result.level is RiskLevel.HIGH
    weights = [f.weight for f in result.findings]
    assert weights == sorted(weights, reverse=True)


@pytest.mark.parametrize(
    ("score", "level"),
    [(0, RiskLevel.LOW), (29, RiskLevel.LOW), (30, RiskLevel.MEDIUM), (59, RiskLevel.MEDIUM),
     (60, RiskLevel.HIGH), (100, RiskLevel.HIGH)],
)  # fmt: skip
def test_level_boundaries(score: int, level: RiskLevel) -> None:
    assert level_for(score) is level


def test_evidence_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scoring, "MAX_EVIDENCE", 2)
    [finding] = assess([reason("url_ip", str(i)) for i in range(5)]).findings
    assert finding.evidence == ["0", "1"]
    assert finding.occurrences == 5


def test_techniques_are_merged() -> None:
    other = Reason("url_ip", Category.LINK, "msg", "x", (mitre.IMPERSONATION,))
    result = assess([reason("url_ip"), other])
    assert {t.id for t in result.findings[0].techniques} == {"T1566.002", "T1656"}
    assert [t.id for t in result.techniques] == ["T1566.002", "T1656"]


def test_empty_is_low() -> None:
    result = assess([])
    assert (result.score, result.level, result.findings) == (0, RiskLevel.LOW, [])


def test_every_code_in_the_source_has_a_weight() -> None:
    # Um código digitado errado num analisador só quebraria na hora de pontuar.
    prefixes = (
        "from|reply|return|display|sender|spf|dkim|dmarc|received|attachment|link|html|url|online"
    )
    pattern = re.compile(rf'"((?:{prefixes})_[a-z_]+)"')
    source_dir = REPO_ROOT / "src" / "soc_toolkit" / "phishing"
    used = {
        code
        for path in Path(source_dir).rglob("*.py")
        for code in pattern.findall(path.read_text(encoding="utf-8"))
    }
    used -= {"display_name", "reply_to", "return_path", "url_count"}  # chaves de JSON
    assert used, "nenhum código encontrado: o padrão de busca quebrou"
    assert used - set(WEIGHTS) == set()
    assert set(WEIGHTS) - used == set(), "peso sem uso"
