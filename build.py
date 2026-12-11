"""
Build script for HID Authenticator.

Usage:
  python build.py              Build the desktop app
  python build.py --service    Build the Windows service executable
  python build.py --clean      Clean build artifacts
"""

import sys
import os
import shutil
import subprocess
import argparse
from pathlib import Path

ROOT = Path(__file__).parent


def clean():
    for d in ["build", "dist", "__pycache__"]:
        p = ROOT / d
        if p.exists():
            shutil.rmtree(p)
            print(f"Removed: {p}")
    for f in ROOT.glob("*.spec.bak"):
        f.unlink()


def check_deps():
    missing = []
    try:
        import PyInstaller
    except ImportError:
        missing.append("pyinstaller")
    try:
        import PySide6
    except ImportError:
        missing.append("PySide6")
    try:
        import wmi
    except ImportError:
        missing.append("wmi")

    if missing:
        print(f"Missing dependencies: {', '.join(missing)}")
        print(f"Install: pip install {' '.join(missing)}")
        return False
    return True


def build_app():
    print("Building HID Authenticator desktop app...")
    if not check_deps():
        return False

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        str(ROOT / "build.spec"),
    ]
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode == 0:
        print(f"\nBuild complete: {ROOT / 'dist' / 'HIDAuthenticator'}")
        return True
    else:
        print("Build failed.")
        return False


def build_service():
    print("Building HID Authenticator Windows service...")
    if not check_deps():
        return False

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--name", "HIDAuthService",
        "--onefile",
        "--console",
        "--hidden-import", "win32timezone",
        "--hidden-import", "wmi",
        "--uac-admin",
        str(ROOT / "windows" / "service.py"),
    ]
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode == 0:
        print(f"\nService build complete: {ROOT / 'dist' / 'HIDAuthService.exe'}")
        return True
    else:
        print("Service build failed.")
        return False


def main():
    parser = argparse.ArgumentParser(description="Build HID Authenticator")
    parser.add_argument("--service", action="store_true", help="Build service executable")
    parser.add_argument("--clean", action="store_true", help="Clean build artifacts")
    parser.add_argument("--all", action="store_true", help="Build everything")
    args = parser.parse_args()

    if args.clean:
        clean()
        return

    if args.all:
        build_app()
        build_service()
    elif args.service:
        build_service()
    else:
        build_app()


if __name__ == "__main__":
    main()
