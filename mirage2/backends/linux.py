"""linux backend: real Docker, useradd, auditctl and nftables. Needs root.

NOT IMPLEMENTED YET. This is milestone M6 and must be built and tested on a
snapshot VM (safety rule 2). It is refused here so nothing touches the host.
"""


def build_linux_backend(*_args, **_kwargs):
    raise NotImplementedError(
        "backend=linux is milestone M6 and is not built yet; use --backend sim")
