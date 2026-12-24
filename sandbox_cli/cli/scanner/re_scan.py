from __future__ import annotations

from pathlib import Path
from typing import Annotated

from cyclopts import Parameter

from sandbox_cli.cli._converters import trace_converter, trace_validator
from sandbox_cli.cli._params import (
    ArtifactFlags,
    IsLocal,
    JsonOutput,
    Key,
    OpenBrowser,
    OutDir,
    RulesPath,
    UnpackFlag,
    WaitTimeout,
    default_key,
)
from sandbox_cli.core.reporting import make_scan_reporter
from sandbox_cli.services.scanner import Rescan, execute_scan
from sandbox_cli.services.scanner.requests import RescanRequest

__all__ = ["re_scan"]


async def re_scan(
    traces: Annotated[
        list[Path],
        Parameter(
            help=(
                "Path to folder with **drakvuf-trace.log.zst or trace.log.zst and tcpdump.pcap** "
                "or **sandbox_logs.zip**"
            ),
            converter=trace_converter,
            validator=trace_validator,
        ),
    ],
    /,
    *,
    rules: RulesPath = None,
    out_dir: OutDir = Path("./sandbox"),
    key: Key = default_key(),
    is_local: IsLocal = False,
    unpack: UnpackFlag = False,
    wait_timeout: WaitTimeout = None,
    artifacts: ArtifactFlags = ArtifactFlags(),
    open_browser: OpenBrowser = False,
    json_output: JsonOutput = False,
) -> None:
    """
    Send traces to re-scan.
    """

    request = RescanRequest(
        key_names=[key],
        out_dir=out_dir,
        rules=rules,
        is_local=is_local,
        unpack=unpack,
        open_browser=open_browser,
        download_options=artifacts.to_options(),
        traces=traces,
        wait_timeout=wait_timeout,
    )
    await execute_scan(Rescan(request), make_scan_reporter(with_image=False, json_output=json_output))
