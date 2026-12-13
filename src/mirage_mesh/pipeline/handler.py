"""Wazuh active-response entry point: read one JSON message on stdin, run the pipeline, exit 0.

Always exits 0 (a failing response script must not disturb Wazuh); invalid input is dropped and
logged by the pipeline. Usage: ``python -m mirage_mesh.pipeline.handler [config.toml]``.
"""

from __future__ import annotations

import os
import sys
from typing import TextIO

from mirage_mesh.config import load_settings
from mirage_mesh.pipeline.log import OrchestrationLog
from mirage_mesh.pipeline.notifiers.base import Notifier
from mirage_mesh.pipeline.notifiers.console import ConsoleNotifier
from mirage_mesh.pipeline.notifiers.file import FileNotifier
from mirage_mesh.pipeline.pipeline import MAX_MESSAGE, AlertPipeline, Result


def build_pipeline(config_path: str | None) -> AlertPipeline:
    if not config_path:
        return AlertPipeline([ConsoleNotifier()], lambda line: print(line, file=sys.stderr))
    s = load_settings(config_path)
    notifiers: list[Notifier] = []
    for backend in s.notify_backends:
        notifiers.append(ConsoleNotifier() if backend == "console" else FileNotifier(s.notify_file))
    return AlertPipeline(notifiers, OrchestrationLog(s.orchestration_log))


def run(stdin: TextIO, config_path: str | None = None) -> Result | None:
    try:
        message = stdin.read(MAX_MESSAGE + 1)
        return build_pipeline(config_path).handle(message)
    except Exception as exc:  # fail closed, never crash the caller
        print(f"mirage_mesh handler error: {type(exc).__name__}", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    run(sys.stdin, args[0] if args else os.environ.get("MIRAGE_MESH_CONFIG"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
