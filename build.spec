# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for HID Authenticator
# Build: pyinstaller build.spec

import sys
from pathlib import Path

block_cipher = None
root = Path(SPECPATH)

a = Analysis(
    [str(root / 'app' / 'main.py')],
    pathex=[str(root)],
    binaries=[],
    datas=[
        (str(root / 'docs'), 'docs'),
    ],
    hiddenimports=[
        'wmi',
        'win32com',
        'win32com.client',
        'win32api',
        'win32service',
        'win32serviceutil',
        'win32event',
        'servicemanager',
        'PySide6',
        'PySide6.QtCore',
        'PySide6.QtGui',
        'PySide6.QtWidgets',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'scipy', 'PIL'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='HIDAuthenticator',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    icon=None,
    uac_admin=True,  # Request admin elevation
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='HIDAuthenticator',
)
