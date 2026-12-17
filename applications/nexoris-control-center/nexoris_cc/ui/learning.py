"""Documentation & Learning Center (Milestone 1: curated references and per-tool docs)."""

from __future__ import annotations

from html import escape

from PySide6.QtWidgets import QTextBrowser, QVBoxLayout, QWidget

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


class LearningPage(QWidget):
    def __init__(self, catalog: Catalog, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.addWidget(page_header(
            "Documentation & Learning",
            "Reference material and official documentation for every catalog tool. "
            "Hands-on exercises against the isolated lab arrive with Phase 7.",
        ))
        view = QTextBrowser()
        view.setOpenExternalLinks(True)
        root.addWidget(view, 1)

        muted = TOKENS["muted"]
        parts = []
        for section, links in REFERENCES:
            items = "".join(f"<li><a href='{u}'>{escape(t)}</a></li>" for t, u in links)
            parts.append(f"<h3>{escape(section)}</h3><ul>{items}</ul>")
        parts.append("<h3>Tool documentation</h3>")
        for cat in sorted(catalog.categories.values(), key=lambda c: c.name):
            tools = catalog.by_category(cat.id)
            items = "".join(
                f"<li><a href='{t.docs}'>{escape(t.name)}</a> "
                f"<span style='color:{muted}'>— {escape(t.description)}</span></li>" for t in tools
            )
            parts.append(f"<h4>{escape(cat.name)}</h4><ul>{items}</ul>")
        view.setHtml("".join(parts))
