#!/usr/bin/env python3
"""Regenerate the README screenshots from the demo (needs Chromium)."""
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets"
SHOTS = {"screenshot-dashboard.png": ("", 1440, 1240), "screenshot-review.png": ("#review", 1440, 900)}


def main():
    browser = shutil.which("chromium") or shutil.which("google-chrome") or sys.exit("Chromium is required.")
    demo = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "demo.py")], stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen("http://127.0.0.1:18765/api/status", timeout=1)
                break
            except OSError:
                time.sleep(.2)
        OUT.mkdir(parents=True, exist_ok=True)
        for name, (anchor, width, height) in SHOTS.items():
            subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                            "--force-device-scale-factor=1.5", f"--window-size={width},{height}",
                            "--virtual-time-budget=6000", f"--screenshot={OUT / name}",
                            "http://127.0.0.1:18765/" + anchor], check=True, capture_output=True)
            print("wrote", OUT / name)
    finally:
        demo.terminate()
        demo.wait()


if __name__ == "__main__":
    main()
