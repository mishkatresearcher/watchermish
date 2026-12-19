"""NetWatcher for Windows - real-time hacker-style network traffic monitor.

All project paths are resolved dynamically from this file's location so the
entire NetWatcher folder stays portable (no hardcoded usernames or drive paths).
"""

from pathlib import Path

__version__ = "1.0.0"
__app_name__ = "NetWatcher"

APP_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = APP_DIR / "data"
LOGS_DIR: Path = APP_DIR / "logs"
DEFAULT_DB_PATH: Path = DATA_DIR / "traffic.db"

__all__ = [
    "__version__",
    "__app_name__",
    "APP_DIR",
    "DATA_DIR",
    "LOGS_DIR",
    "DEFAULT_DB_PATH",
]
