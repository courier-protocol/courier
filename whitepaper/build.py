"""Builds courier-whitepaper.html (one file) and the PDF. Needs Pillow and Google Chrome."""
import base64, io, os, subprocess
from PIL import Image
H = os.path.dirname(os.path.abspath(__file__)); B = os.path.join(H, "..", "brand", "fonts")
uri = lambda b, m: f"data:{m};base64," + base64.b64encode(b).decode()
rd = lambda p: open(p, "rb").read()
im = Image.open(os.path.join(H, "..", "logo.png")).convert("RGB"); w, h = im.size
im = im.crop((60, 65, 430, 435)).resize((138, 138), Image.LANCZOS)
buf = io.BytesIO(); im.save(buf, "PNG", optimize=True)
for src, out in (("source.html", "courier-whitepaper.html"), ("../brand/source.html", "../brand/brand-sheet.html")):
    p = os.path.join(H, src)
    if os.path.exists(p):
        t = open(p).read().replace("@@REG@@", uri(rd(f"{B}/Homing-Regular.woff2"), "font/woff2")).replace("@@BOLD@@", uri(rd(f"{B}/Homing-Medium.woff2"), "font/woff2")).replace("@@LOGO@@", uri(buf.getvalue(), "image/png"))
        open(os.path.join(H, out), "w").write(t)
subprocess.run(["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--headless", "--disable-gpu", "--no-pdf-header-footer", "--virtual-time-budget=8000",
                "--print-to-pdf=" + os.path.join(H, "courier-whitepaper.pdf"), "file://" + os.path.join(H, "courier-whitepaper.html")], stderr=subprocess.DEVNULL, check=True, timeout=60)
