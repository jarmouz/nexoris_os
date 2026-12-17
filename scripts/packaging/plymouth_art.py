"""Procedural artwork for the NEXORIS Plymouth theme (two-step plugin).

Everything is drawn with QPainter at package-build time: a rotating hexagon
spinner, and the password-prompt assets (lock, entry field, bullet) needed for
encrypted-disk unlock. Original artwork, CC-BY-SA-4.0.
"""

from __future__ import annotations

import math
import os
from pathlib import Path

CYAN, BLUE, PURPLE = "#00D4FF", "#2F7BFF", "#8B5CF6"
DIM, FIELD = "#1B2A3A", "#121821"
FRAMES = 30


def _app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QGuiApplication
    return QGuiApplication.instance() or QGuiApplication([])


def _canvas(w: int, h: int):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage, QPainter
    _app()
    img = QImage(w, h, QImage.Format_ARGB32_Premultiplied)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    return img, p


def _hex_points(cx: float, cy: float, r: float):
    from PySide6.QtCore import QPointF
    return [QPointF(cx + r * math.sin(math.radians(60 * i)), cy - r * math.cos(math.radians(60 * i)))
            for i in range(6)]


def _point_on_hex(points, t: float):
    """Point at fraction t (0..1) along the closed hexagon outline."""
    from PySide6.QtCore import QPointF
    t = (t % 1.0) * 6
    i = int(t)
    a, b = points[i], points[(i + 1) % 6]
    f = t - i
    return QPointF(a.x() + (b.x() - a.x()) * f, a.y() + (b.y() - a.y()) * f)


def spinner_frame(index: int, size: int = 64):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QPainterPath, QPen, QPolygonF
    img, p = _canvas(size, size)
    pts = _hex_points(size / 2, size / 2, size * 0.40)
    p.setPen(QPen(QColor(DIM), size * 0.06, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPolygon(QPolygonF(pts))
    head = index / FRAMES
    steps = 24
    for k in range(steps):                     # comet tail: fades from purple to cyan
        t0 = head - 0.34 * (1 - k / steps)
        t1 = head - 0.34 * (1 - (k + 1) / steps)
        colour = QColor(PURPLE) if k < steps // 3 else QColor(BLUE) if k < 2 * steps // 3 else QColor(CYAN)
        colour.setAlphaF(0.25 + 0.75 * (k + 1) / steps)
        path = QPainterPath(_point_on_hex(pts, t0))
        for s in range(1, 5):
            path.lineTo(_point_on_hex(pts, t0 + (t1 - t0) * s / 4))
        p.setPen(QPen(colour, size * 0.08, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(path)
    p.end()
    return img


def lock_icon(size: int = 24):
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor, QPen
    img, p = _canvas(size, size)
    p.setPen(QPen(QColor(CYAN), size * 0.12, Qt.SolidLine, Qt.RoundCap))
    p.drawArc(QRectF(size * 0.28, size * 0.08, size * 0.44, size * 0.50), 0, 180 * 16)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(CYAN))
    p.drawRoundedRect(QRectF(size * 0.16, size * 0.42, size * 0.68, size * 0.50), size * 0.1, size * 0.1)
    p.setBrush(QColor(FIELD))
    p.drawEllipse(QRectF(size * 0.43, size * 0.56, size * 0.14, size * 0.14))
    p.end()
    return img


def entry_field(width: int = 320, height: int = 36):
    from PySide6.QtCore import QRectF
    from PySide6.QtGui import QColor, QPen
    img, p = _canvas(width, height)
    p.setPen(QPen(QColor(BLUE), 1.5))
    p.setBrush(QColor(FIELD))
    p.drawRoundedRect(QRectF(1, 1, width - 2, height - 2), 6, 6)
    p.end()
    return img


def bullet(size: int = 10):
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor
    img, p = _canvas(size, size)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(CYAN))
    p.drawEllipse(QRectF(1, 1, size - 2, size - 2))
    p.end()
    return img


def write_theme_images(directory: Path) -> list[Path]:
    """Write every image the two-step theme loads; returns the files written."""
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for i in range(FRAMES):
        frame = spinner_frame(i)
        for prefix in ("throbber", "animation"):
            path = directory / f"{prefix}-{i + 1:04d}.png"
            frame.save(str(path), "PNG")
            written.append(path)
    for name, img in (("lock.png", lock_icon()), ("entry.png", entry_field()), ("bullet.png", bullet())):
        img.save(str(directory / name), "PNG")
        written.append(directory / name)
    return written
