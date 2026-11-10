"""Project paths shared by scanner and reporting entry points.

Resolve the project from this source file, including on a first run before any
results or reports directory exists. Importing this module creates no files.
"""
from pathlib import Path

REPORT_MODULE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = REPORT_MODULE_DIR.parent
CONFIG_DIR = REPORT_MODULE_DIR / "config"
RESULTS_DIR = PROJECT_ROOT / "results"
REPORTS_DIR = PROJECT_ROOT / "reports"
MANIFESTS_DIR = PROJECT_ROOT / "manifests"
FIXTURES_DIR = PROJECT_ROOT / "fixtures"
HISTORY_DIR = PROJECT_ROOT / "history"
LOGS_DIR = PROJECT_ROOT / "logs"
