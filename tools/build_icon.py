"""Write packaging/dbmasker.ico from the application's SVG: python tools/build_icon.py"""

import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from PySide6.QtCore import QBuffer, QByteArray, QIODevice  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402

from dbmasker.gui.design.icons import app_icon  # noqa: E402

app = QGuiApplication([])
images = []
for size in (16, 24, 32, 48, 64, 128, 256):
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    app_icon().pixmap(size, size).save(buffer, "PNG")
    images.append((size, bytes(data)))
offset, entries = 6 + 16 * len(images), b""
for size, png in images:
    entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(png), offset)
    offset += len(png)
(ROOT / "packaging" / "dbmasker.ico").write_bytes(
    struct.pack("<HHH", 0, 1, len(images)) + entries + b"".join(png for _, png in images))
