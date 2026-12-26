"""Shared structured result model for the master audit."""
import logging
from dataclasses import dataclass, field
from datetime import datetime

from routerscope.utils.command import CommandError

log = logging.getLogger("routerscope")


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Skipped(Exception):
    """The module did not apply, or the user did not authorise it."""


class Unavailable(Exception):
    """The information cannot be obtained on this system or network."""


@dataclass
class ModuleResult:
    title: str
    source: str
    status: str = "completed"  # completed, partial, failed, skipped, unavailable
    started: str = field(default_factory=now)
    finished: str = ""
    detail: str = ""
    tables: dict[str, list[list[str]]] = field(default_factory=dict)  # row 0 = header
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.status}: {self.detail}" if self.detail else self.status


class Session:
    """Run modules in isolation; one failure never stops the others."""

    def __init__(self, status=lambda text: None):
        self.modules: list[ModuleResult] = []
        self.status = status

    def run(self, title: str, source: str, work) -> ModuleResult:
        self.status(title)
        result = ModuleResult(title, source)
        self.modules.append(result)
        try:
            work(result)
            if result.errors and result.status == "completed":
                result.status = "partial"
        except Skipped as exc:
            result.status, result.detail = "skipped", str(exc)
        except Unavailable as exc:
            result.status, result.detail = "unavailable", str(exc)
        except Exception as exc:  # isolation boundary: record it and carry on
            log.debug("module %s failed", title, exc_info=True)
            missing = isinstance(exc, CommandError) and "is not installed" in str(exc)
            result.status = "unavailable" if missing else "failed"
            result.detail = str(exc) or type(exc).__name__
            result.errors.append(f"{type(exc).__name__}: {exc}")
        result.finished = now()
        return result
