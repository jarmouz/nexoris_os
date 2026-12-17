"""Learning Center: content matches the application it describes, and the page works offline."""

import re

import pytest

from nexoris_cc import learning_content as content
from nexoris_cc import scans
from nexoris_cc.redteam import knowledge_base


def _text(html):
    return re.sub(r"<[^>]+>", "", html)


def test_guides_name_real_profiles_and_controls():
    text = " ".join(_text(h) for _t, h in content.GUIDES + content.EXERCISES)
    names = {p.name for p in scans.PROFILES}
    assert "Top 1000 TCP ports + service versions" in names and "Top 1000 TCP ports + service versions" in text
    for word in ("SAFE", "ACTIVE", "INTRUSIVE"):
        assert word.lower() in {p.intensity for p in scans.PROFILES}
    for label in ("Exclude", "Check", "Export Atomic plan", "Export Navigator layer", "Import from Caldera",
                  "Verify all", "Add custody event", "Export JSON + CSV", "Add in-scope hostnames to assets"):
        assert label in text, label


def test_exercise_techniques_exist_in_the_bundled_attack_data():
    kb = knowledge_base()
    text = " ".join(h for _t, h in content.EXERCISES + content.GUIDES)
    ids = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text))
    assert ids >= {"T1082", "T1016", "T1057"}
    for tid in ids:
        assert kb.get(tid) is not None, tid


def test_cvss_example_in_exercise_scores_as_stated():
    from nexoris_cc import cvss
    assert "5.3" in _text(content.EXERCISES[0][1])
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == 5.3


def test_owasp_list_is_complete():
    assert [a for a, _n, _d in content.OWASP_TOP10_2021] == [f"A{n:02d}" for n in range(1, 11)]


def test_learning_page_topics_and_attack_browser(catalog):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    from nexoris_cc.ui.learning import LearningPage
    QApplication.instance() or QApplication([])
    page = LearningPage(catalog)
    assert page.show_topic("Pentest workflow")
    assert "Scans" in page.stack.currentWidget().toPlainText()
    assert page.show_topic("MITRE ATT&CK knowledge base")
    browser = page.attack
    browser.search.setText("T1059.004")
    assert browser.results.count() == 1
    html = browser.detail.toPlainText()
    assert "Unix Shell" in html and "Execution" in html and "attack.mitre.org/techniques/T1059/004" in html
    browser.search.setText("T1059")
    browser.results.setCurrentRow(0)
    assert "Sub-techniques" in browser.detail.toPlainText()
    browser.search.setText("")
    browser.tactic.setCurrentIndex(browser.tactic.findData("exfiltration"))
    assert 0 < browser.results.count() < len(browser.kb.techniques)
    assert page.show_topic("Tool documentation") and "Nmap" in page.stack.currentWidget().toPlainText()
    assert not page.show_topic("No such topic")
