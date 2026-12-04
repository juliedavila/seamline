#!/usr/bin/env python3
"""Renders docs/diagrams/*.mmd to docs/assets/*.png.

The README shows the PNGs, not Mermaid code blocks, because not every
GitHub client renders Mermaid (the mobile apps show the source text).

Needs Python Playwright, a local Chrome, and Mermaid's browser bundle:

    npm install mermaid@11            # anywhere
    scripts/render-diagrams.py path/to/node_modules/mermaid/dist/mermaid.min.js

Run it after changing a .mmd file and commit the PNGs it writes, with
docs/assets/diagram-sources.sha256, which it also writes.
"""
import hashlib
import pathlib
import sys

from playwright.sync_api import sync_playwright

root = pathlib.Path(__file__).resolve().parent.parent
if len(sys.argv) != 2:
    sys.exit(__doc__)
bundle = pathlib.Path(sys.argv[1]).resolve().read_text()

PAGE = """<!doctype html><meta charset="utf-8">
<style>body{margin:0;background:#fff;font-family:Helvetica,Arial,sans-serif}
#d{display:inline-block;padding:16px}</style><div id="d"></div>"""

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    page = browser.new_page(viewport={"width": 1400, "height": 900}, device_scale_factor=2)
    for source in sorted((root / "docs" / "diagrams").glob("*.mmd")):
        page.set_content(PAGE)
        page.add_script_tag(content=bundle)
        page.evaluate(
            """async (text) => {
                mermaid.initialize({startOnLoad: false, theme: 'neutral', securityLevel: 'strict',
                    flowchart: {useMaxWidth: false}, sequence: {useMaxWidth: false}});
                const {svg} = await mermaid.render('g', text);
                document.getElementById('d').innerHTML = svg;
            }""",
            source.read_text(),
        )
        out = root / "docs" / "assets" / (source.stem + ".png")
        page.locator("#d").screenshot(path=str(out))
        print("wrote", out.relative_to(root))
    browser.close()

# The hash of each source goes beside the images. A test fails when a source
# has changed since, so a figure cannot fall behind it unnoticed.
sources = sorted((root / "docs" / "diagrams").glob("*.mmd"))
(root / "docs" / "assets" / "diagram-sources.sha256").write_text(
    "".join(f"{hashlib.sha256(s.read_bytes()).hexdigest()}  {s.name}\n" for s in sources)
)
