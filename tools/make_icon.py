"""Draws assets/clearscan.ico. Only needed again if you want to change the icon.

Windows picks the stored size nearest to what it needs: 16 to 48 pixels for the title bar and
taskbar, depending on screen scaling. Each size is drawn separately so that small ones stay
sharp. 256 is stored as PNG and the others as bitmaps, which is what Windows expects.
"""

import struct
import sys
from pathlib import Path

from PyQt6.QtCore import QBuffer, QIODevice, QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPen, QPolygonF

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def draw(size: int) -> QImage:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 256, size / 256)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#123B3A"))
    p.drawRoundedRect(QRectF(4, 4, 248, 248), 56, 56)

    def line(colour: str, width: float, *points: tuple[float, float]) -> None:
        pen = QPen(QColor(colour), width)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))

    if size < 32:  # no room for a tick inside a magnifying glass, so only the tick
        line("#5FD3A6", 38, (66, 132), (110, 176), (190, 84))
    else:
        p.setBrush(Qt.BrushStyle.NoBrush)
        line("#F3F6F4", 22, (160, 160), (202, 202))
        p.drawEllipse(QPointF(114, 114), 62, 62)
        line("#5FD3A6", 20, (86, 115), (107, 136), (142, 94))
    p.end()
    return image


def as_png(image: QImage) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def as_bitmap(image: QImage) -> bytes:
    size = image.width()
    pixels = image.constBits().asstring(image.sizeInBytes())
    rows = [pixels[y * size * 4 : (y + 1) * size * 4] for y in reversed(range(size))]
    mask = bytes((size + 31) // 32 * 4 * size)  # unused, the alpha channel does the work
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    return header + b"".join(rows) + mask


def main() -> None:
    app = QGuiApplication(sys.argv)  # noqa: F841 - must exist while drawing
    images = [as_png(draw(s)) if s == 256 else as_bitmap(draw(s)) for s in SIZES]
    offset = 6 + 16 * len(SIZES)
    entries = b""
    for size, data in zip(SIZES, images, strict=True):
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    target = Path(__file__).resolve().parent.parent / "assets" / "clearscan.ico"
    target.write_bytes(struct.pack("<HHH", 0, 1, len(SIZES)) + entries + b"".join(images))
    print(f"Saved {target.name}: {len(SIZES)} sizes, {offset:,} bytes")


if __name__ == "__main__":
    main()
