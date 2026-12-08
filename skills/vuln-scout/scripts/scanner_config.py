#!/usr/bin/env python3
"""Shared constants, exemption tables, and finding helpers for vuln-scout."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

IGNORE_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    "coverage",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "target",
    "vendor",
    "bin",
    "obj",
    ".terraform",
    ".gradle",
    ".idea",
    ".vscode",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}

SECRET_HOLDING_DIRS = {"_gizli", "secrets", ".secrets", "keys", "certs", "private"}
CLUTTER_DIR_NAMES = {"_to_delete", "_sync", "_build", "_backup", "_old", "_trash", "graphify-out"}

LOCKFILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
}

ENV_EXAMPLE_FILES = {".env.example", ".env.sample", ".env.template", "env.example"}

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_LEN = 2000

EXT_TO_LANG = {
    ".py": "Python",
    ".pyw": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript (JSX)",
    ".ts": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".tsx": "TypeScript (TSX)",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".cs": "C#",
    ".php": "PHP",
    ".rb": "Ruby",
    ".sql": "SQL",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".json": "JSON",
    ".toml": "TOML",
    ".xml": "XML",
}

CODE_LANGS = {
    "Python",
    "JavaScript",
    "JavaScript (JSX)",
    "TypeScript",
    "TypeScript (TSX)",
    "Java",
    "Kotlin",
    "Go",
    "Rust",
    "C#",
    "PHP",
    "Ruby",
}

BRACE_LANGS = {
    "JavaScript",
    "JavaScript (JSX)",
    "TypeScript",
    "TypeScript (TSX)",
    "Java",
    "Kotlin",
    "Go",
    "Rust",
    "C#",
    "PHP",
}

SEVERITY_RANK = {"BLOCKER": 5, "CRITICAL": 4, "MAJOR": 3, "MINOR": 2, "INFO": 1}

REMEDIATION_MINUTES = {
    "BLOCKER": 60,
    "CRITICAL": 35,
    "MAJOR": 20,
    "MINOR": 10,
    "INFO": 5,
}

EXEMPT_EXPORTS = {
    "default",
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
    "middleware",
    "loader",
    "action",
    "getServerSideProps",
    "getStaticProps",
    "getStaticPaths",
    "generateMetadata",
    "generateStaticParams",
    "metadata",
    "viewport",
    "Page",
    "Layout",
    "Error",
    "Loading",
    "NotFound",
    "main",
    "app",
    "handler",
    "lambda_handler",
    "config",
    "setup",
    "teardown",
}

EXEMPT_FILE_STEMS = {
    "index",
    "main",
    "app",
    "server",
    "cli",
    "manage",
    "wsgi",
    "asgi",
    "__init__",
    "__main__",
    "conftest",
    "setup",
    "page",
    "layout",
    "route",
    "middleware",
    "loading",
    "error",
    "not-found",
    "global-error",
    "vite.config",
    "next.config",
    "tailwind.config",
    "postcss.config",
    "eslint.config",
    "jest.config",
    "vitest.config",
    "webpack.config",
    "babel.config",
    "tsconfig",
}

EXEMPT_PATH_PARTS = {
    "pages",
    "app",
    "routes",
    "api",
    "cmd",
    "scripts",
    "migrations",
    "alembic",
    "tests",
    "test",
    "__tests__",
    "spec",
    "e2e",
    "public",
    "bin",
}

EXEMPT_DEPS = {
    "typescript",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "uvicorn",
    "gunicorn",
    "pg",
    "mysql2",
    "sqlite3",
    "prisma",
    "@prisma/client",
    "dotenv",
    "tsx",
    "ts-node",
    "nodemon",
    "eslint",
    "prettier",
    "biome",
    "jest",
    "vitest",
    "pytest",
    "pytest-cov",
    "wheel",
    "setuptools",
    "pip",
    "psycopg2",
    "psycopg2-binary",
    "pymysql",
    "cryptography",
    "python-dotenv",
    "lxml",
}

# Packages loaded by another dependency at runtime, never imported by app code directly.
IMPLICIT_PEER_DEPS = {
    "sharp": ("next",),
    "rxjs": ("@nestjs/core", "@nestjs/common"),
    "reflect-metadata": ("@nestjs/core", "typeorm", "type-graphql", "inversify"),
    "nodemailer": ("next-auth", "@auth/core"),
    "react-dom": ("react", "next"),
    "eslint-config-next": ("next",),
}

PYPI_IMPORT_ALIASES = {
    "pyyaml": "yaml",
    "pillow": "pil",
    "pyjwt": "jwt",
    "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn",
    "opencv-python": "cv2",
    "opencv-python-headless": "cv2",
    "python-dateutil": "dateutil",
    "python-jose": "jose",
    "python-multipart": "multipart",
    "pydantic-settings": "pydantic_settings",
    "dnspython": "dns",
    "graphql-core": "graphql",
    "attrs": "attr",
}

SAFE_SANITIZER_FUNCS = {
    "int",
    "float",
    "bool",
    "len",
    "UUID",
    "uuid.UUID",
    "shlex.quote",
    "quote",
    "html.escape",
    "escape",
    "urllib.parse.quote",
    "sanitize",
    "sanitizeHtml",
    "DOMPurify.sanitize",
}

MOCK_MARKERS = (
    "example",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "fake",
    "placeholder",
    "sample",
    "localhost",
    "127.0.0.1",
    "xxx",
    "redacted",
    "replace_me",
    "insert_",
    "<your",
    "test_key",
    "test-secret",
)


def is_test_path(rel_path: str) -> bool:
    """Return True if relative path belongs to a test suite or fixture."""
    norm = rel_path.replace("\\", "/").lower()
    parts = set(norm.split("/"))
    if parts & {"test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures", "__mocks__"}:
        return True
    name = norm.rsplit("/", 1)[-1]
    return (
        name.startswith("test_")
        or ".test." in name
        or ".spec." in name
        or "_test." in name
        or "tests." in name
    )


VENDOR_DIR_PARTS = {"vendor", "vendors", "third_party", "third-party", "thirdparty", "assets", "static", "public", "lib-external"}
VENDOR_BANNER_RE = re.compile(r"(?:@license|@author|\(c\)|copyright|@version\s+\d|^/\*!)", re.IGNORECASE)


def is_vendored_asset(rel_path: str, lang: str, lines: List[str]) -> bool:
    """Minified or copied-in third-party JS/CSS bundles that no one in the repo maintains."""
    if not lang.startswith(("JavaScript", "CSS")):
        return False
    norm = rel_path.replace("\\", "/").lower()
    name = norm.rsplit("/", 1)[-1]
    if name.endswith((".min.js", ".min.css", ".bundle.js", "-bundle.js")):
        return True
    head = lines[:40]
    if head and max(len(x) for x in head) > 1000:
        return True
    in_vendor_dir = bool(set(norm.split("/")[:-1]) & VENDOR_DIR_PARTS)
    return in_vendor_dir and len(lines) > 2000 and any(VENDOR_BANNER_RE.search(x) for x in head)


def is_mock_value(val: str) -> bool:
    """Filter obvious placeholder, example, or env-lookup strings."""
    low = val.strip().lower()
    if any(m in low for m in MOCK_MARKERS):
        return True
    if low.startswith(("env.", "process.env", "os.environ", "${", "{{")):
        return True
    return len(set(low)) <= 3


def make_finding(
    rule_id: str,
    severity: str,
    category: str,
    location: Tuple[str, int],
    detail: Dict[str, Optional[str]],
) -> Dict[str, Any]:
    """Build a normalized finding record with <= 5 parameters."""
    file_path, line = location
    return {
        "rule_id": rule_id,
        "severity": severity,
        "category": category,
        "file": file_path,
        "line": line,
        "message": detail.get("message") or "",
        "remediation": detail.get("remediation") or "",
        "cwe": detail.get("cwe") or "",
        "owasp": detail.get("owasp") or "",
        "evidence": (detail.get("evidence") or "")[:180].strip(),
        "confidence": detail.get("confidence") or "High",
    }
