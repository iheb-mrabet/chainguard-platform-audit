"""Controlled fixtures for automated validation only."""
from io import BytesIO
import secrets
import zipfile

def make_scan_fixture(insecure: bool) -> bytes:
    files = {"app.py": "def greet(name):\n    return 'Hello ' + name\n",
             "requirements.txt": "# No dependencies\n",
             "Dockerfile": "FROM python:3.12-slim\nUSER 10001\n"}
    if insecure:
        files["app.py"] = "def calculate(expression):\n    return eval(expression)\n"
        files["Dockerfile"] = "FROM python:latest\n"
        # Generate a throwaway test value in memory; no static credential in source control.
        fixture_value = secrets.token_hex(24)
        files["settings.py"] = f'password = {fixture_value!r}\n'
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return buffer.getvalue()
