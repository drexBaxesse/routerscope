"""Run read-only system commands safely."""
import os
import subprocess


class CommandError(RuntimeError):
    """A system command is missing, failed or timed out."""


def run(args: list[str], timeout: float = 10.0) -> str:
    """Run a command without a shell and return its standard output."""
    try:
        done = subprocess.run(
            args, capture_output=True, text=True, errors="replace",
            timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C.UTF-8"},
        )
    except FileNotFoundError as exc:
        raise CommandError(f"'{args[0]}' is not installed") from exc
    except OSError as exc:
        raise CommandError(f"cannot run '{args[0]}': {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandError(f"'{args[0]}' timed out after {timeout:g}s") from exc
    if done.returncode != 0:
        detail = done.stderr.strip() or f"exit code {done.returncode}"
        raise CommandError(f"'{' '.join(args)}' failed: {detail}")
    return done.stdout
