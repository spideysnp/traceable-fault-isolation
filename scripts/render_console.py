"""Render rich console SVGs to PNG and crop below the run statistics line."""
import re, subprocess, sys
from pathlib import Path
from PIL import Image

def render(svg: Path, png: Path, zoom=2.0):
    text = svg.read_text()
    vb = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', text)
    vh = float(vb.group(2))
    tr = re.search(r'<g transform="translate\(([\d.]+), ([\d.]+)\)"', text)
    oy = float(tr.group(2)) if tr else 0.0
    m = re.search(r'y="([\d.]+)"[^>]*>probes&#160;\d+/\d+&#160;&#160;turns', text)
    subprocess.run(["rsvg-convert", "-z", str(zoom), str(svg), "-o", str(png)], check=True)
    if m:
        im = Image.open(png)
        cut = int((float(m.group(1)) + oy + 7) * im.height / vh)
        im = im.crop((0, 0, im.width, min(cut, im.height)))
        im.save(png, optimize=True)
    return png

if __name__ == "__main__":
    for s in sys.argv[1:]:
        p = Path(s)
        print(render(p, p.with_suffix(".png")))
