"""Documentation & Learning Center: workflow guides, exercises, offline ATT&CK and OWASP references, tool docs."""

from __future__ import annotations

from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QSplitter, QStackedWidget, QTextBrowser,
    QVBoxLayout, QWidget,
)

from nexoris_cc import learning_content as content
from nexoris_cc.catalog import Catalog
from nexoris_cc.ui.theme import TOKENS
from nexoris_cc.ui.widgets import page_header

REFERENCES = [
    ("Methodologies", [
        ("OWASP Web Security Testing Guide", "https://owasp.org/www-project-web-security-testing-guide/"),
        ("OWASP Top 10", "https://owasp.org/www-project-top-ten/"),
        ("OWASP ASVS", "https://owasp.org/www-project-application-security-verification-standard/"),
        ("NIST SP 800-115 — Technical Guide to Information Security Testing",
         "https://csrc.nist.gov/pubs/sp/800/115/final"),
        ("PTES — Penetration Testing Execution Standard", "http://www.pentest-standard.org/"),
    ]),
    ("Adversary knowledge", [
        ("MITRE ATT&CK Enterprise matrix", "https://attack.mitre.org/matrices/enterprise/"),
        ("MITRE D3FEND", "https://d3fend.mitre.org/"),
        ("CISA Known Exploited Vulnerabilities", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    ]),
    ("Incident response & forensics", [
        ("NIST SP 800-61r3 — Incident Response", "https://csrc.nist.gov/pubs/sp/800/61/r3/final"),
        ("NIST SP 800-86 — Integrating Forensic Techniques into IR", "https://csrc.nist.gov/pubs/sp/800/86/final"),
    ]),
    ("Debian & NEXORIS administration", [
        ("Debian Administrator's Handbook", "https://debian-handbook.info/"),
        ("Debian Security Information", "https://www.debian.org/security/"),
        ("AppArmor documentation", "https://gitlab.com/apparmor/apparmor/-/wikis/Documentation"),
        ("nftables wiki", "https://wiki.nftables.org/"),
    ]),
]


class AttackBrowser(QWidget):
    """Offline MITRE ATT&CK Enterprise knowledge base (bundled data, no network needed)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        from nexoris_cc.redteam import knowledge_base
        self.kb = knowledge_base()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Search technique ID or name, e.g. T1059 or phishing")
        self.tactic = QComboBox()
        self.tactic.addItem(f"All {len(self.kb.tactics)} tactics", None)
        for t in self.kb.tactics:
            self.tactic.addItem(f"{t['id']} {t['name']}", t["shortname"])
        row.addWidget(self.search, 2)
        row.addWidget(self.tactic, 1)
        lay.addLayout(row)
        split = QSplitter(Qt.Horizontal)
        self.results = QListWidget()
        self.detail = _browser()
        split.addWidget(self.results)
        split.addWidget(self.detail)
        split.setSizes([360, 640])
        lay.addWidget(split, 1)
        self.notice = QLabel(f"ATT&CK Enterprise {self.kb.version}, {len(self.kb.techniques)} techniques and "
                             f"sub-techniques. {self.kb.notice}")
        self.notice.setWordWrap(True)
        self.notice.setStyleSheet(f"color: {TOKENS['muted']}")
        lay.addWidget(self.notice)
        self.search.textChanged.connect(self.refresh)
        self.tactic.currentIndexChanged.connect(self.refresh)
        self.results.currentItemChanged.connect(self._show)
        self.refresh()

    def refresh(self) -> None:
        self.results.clear()
        for t in self.kb.search(self.search.text(), self.tactic.currentData(), limit=1000):
            item = QListWidgetItem(f"{t.id}  {t.full_name}")
            item.setData(Qt.UserRole, t.id)
            self.results.addItem(item)
        if self.results.count():
            self.results.setCurrentRow(0)
        else:
            self.detail.setHtml("<p>No technique matches.</p>")

    def _show(self) -> None:
        item = self.results.currentItem()
        if item is None:
            return
        t = self.kb.get(item.data(Qt.UserRole))
        tactics = ", ".join(escape(self.kb.tactic_names.get(x, x)) for x in t.tactics)
        subs = [s for s in self.kb.techniques.values() if s.id.startswith(t.id + ".")] if "." not in t.id else []
        html = [f"<h2>{escape(t.id)} {escape(t.full_name)}</h2>",
                f"<p><b>Tactics:</b> {tactics}<br><b>Platforms:</b> {escape(', '.join(t.platforms))}</p>",
                f"<p>{escape(t.description)}</p>"]
        if subs:
            html.append("<h3>Sub-techniques</h3><ul>" + "".join(f"<li>{escape(s.id)} {escape(s.name)}</li>"
                                                              for s in sorted(subs, key=lambda s: s.id)) + "</ul>")
        if t.mitigations:
            html.append("<h3>Mitigations</h3><ul>" + "".join(f"<li>{escape(m)}</li>" for m in t.mitigations) + "</ul>")
        html.append(f"<p><a href='{escape(t.url)}'>{escape(t.url)}</a></p>")
        self.detail.setHtml("".join(html))


def _browser() -> QTextBrowser:
    view = QTextBrowser()
    view.setOpenExternalLinks(True)
    view.document().setDefaultStyleSheet(f"a {{ color: {TOKENS['cyan']}; }} tt {{ color: {TOKENS['cyan']}; }}")
    return view


def _page(html: str) -> QTextBrowser:
    view = _browser()
    view.setHtml(html)
    return view


class LearningPage(QWidget):
    def __init__(self, catalog: Catalog, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.addWidget(page_header(
            "Documentation & Learning",
            "Workflow guides, hands-on exercises against local targets, the MITRE ATT&CK knowledge base and OWASP "
            "references, all available offline; plus official documentation for every catalog tool.",
        ))
        split = QSplitter(Qt.Horizontal)
        self.topics = QListWidget()
        self.topics.setObjectName("Nav")
        self.stack = QStackedWidget()
        split.addWidget(self.topics)
        split.addWidget(self.stack)
        split.setSizes([280, 1000])
        root.addWidget(split, 1)

        self._add_header("Guides")
        for title, html in content.GUIDES:
            self._add(title, _page(f"<h2>{escape(title)}</h2>{html}"))
        self._add_header("Exercises")
        for title, html in content.EXERCISES:
            self._add(title, _page(f"<h2>Exercise {escape(title)}</h2>{html}"))
        self._add_header("Reference")
        self.attack = AttackBrowser()
        self._add("MITRE ATT&CK knowledge base", self.attack)
        self._add("OWASP Top 10 (2021)", _page(self._owasp_html()))
        self._add("Methodologies & standards", _page(self._references_html()))
        self._add("Tool documentation", _page(self._tools_html(catalog)))
        self.topics.currentRowChanged.connect(self._select)
        self.topics.setCurrentRow(1)

    def _add_header(self, text: str) -> None:
        item = QListWidgetItem(text.upper())
        item.setFlags(Qt.NoItemFlags)
        item.setData(Qt.UserRole, -1)
        self.topics.addItem(item)

    def _add(self, title: str, widget: QWidget) -> None:
        item = QListWidgetItem(title)
        item.setData(Qt.UserRole, self.stack.addWidget(widget))
        self.topics.addItem(item)

    def _select(self, row: int) -> None:
        index = self.topics.item(row).data(Qt.UserRole) if row >= 0 else -1
        if index is not None and index >= 0:
            self.stack.setCurrentIndex(index)

    def show_topic(self, title: str) -> bool:
        for row in range(self.topics.count()):
            if self.topics.item(row).text() == title:
                self.topics.setCurrentRow(row)
                return True
        return False

    @staticmethod
    def _owasp_html() -> str:
        rows = "".join(f"<tr><td><b>{a}</b></td><td><b>{escape(n)}</b><br>{escape(d)}</td></tr>"
                       for a, n, d in content.OWASP_TOP10_2021)
        return ("<h2>OWASP Top 10 — 2021 edition</h2><p>The ten most critical web application security risks. "
                "Newer editions are published at <a href='https://owasp.org/www-project-top-ten/'>owasp.org</a>.</p>"
                f"<table cellpadding='6'>{rows}</table>")

    @staticmethod
    def _references_html() -> str:
        parts = ["<h2>Methodologies & standards</h2>"]
        for section, links in REFERENCES:
            items = "".join(f"<li><a href='{u}'>{escape(t)}</a></li>" for t, u in links)
            parts.append(f"<h3>{escape(section)}</h3><ul>{items}</ul>")
        return "".join(parts)

    @staticmethod
    def _tools_html(catalog: Catalog) -> str:
        muted = TOKENS["muted"]
        parts = ["<h2>Tool documentation</h2>"]
        for cat in sorted(catalog.categories.values(), key=lambda c: c.name):
            items = "".join(
                f"<li><a href='{t.docs}'>{escape(t.name)}</a> "
                f"<span style='color:{muted}'>— {escape(t.description)}</span></li>" for t in catalog.by_category(cat.id))
            parts.append(f"<h3>{escape(cat.name)}</h3><ul>{items}</ul>")
        return "".join(parts)
