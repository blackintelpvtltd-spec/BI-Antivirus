"""
BI Antivirus - Production Server Entrypoint for Render / Reverse-Proxy Deployments.

Binds 0.0.0.0:$PORT (use_tls=False behind Render's TLS-terminating HTTPS proxy),
or enables direct TLS if BI_TLS_CERT and BI_TLS_KEY are explicitly configured.
Never logs secrets, OTPs, or API keys.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Optional

from bi_antivirus.backend.update_server import CentralUpdateBackend, CentralUpdateHTTPSServer

logger = logging.getLogger("bi_antivirus.backend.production_server")


def create_production_server(
    host: Optional[str] = None,
    port: Optional[int] = None,
    backend_dir: Optional[Path] = None,
) -> CentralUpdateHTTPSServer:
    """Instantiate CentralUpdateBackend and CentralUpdateHTTPSServer for production hosting."""
    os.environ.setdefault("BI_PRODUCTION_MODE", "1")
    resolved_host = host or os.environ.get("BI_HOST", "0.0.0.0")
    resolved_port = int(port if port is not None else os.environ.get("PORT", "8443"))

    cert_env = os.environ.get("BI_TLS_CERT", "").strip()
    key_env = os.environ.get("BI_TLS_KEY", "").strip()
    use_tls = bool(cert_env and key_env)

    backend = CentralUpdateBackend(backend_dir=backend_dir)
    server = CentralUpdateHTTPSServer(
        backend=backend,
        certfile=Path(cert_env) if cert_env else None,
        keyfile=Path(key_env) if key_env else None,
        host=resolved_host,
        port=resolved_port,
        use_tls=use_tls,
    )
    return server


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("BI_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    server = create_production_server()
    bound_port = server.start()
    logger.info(
        "BI Antivirus backend listening on %s:%s (use_tls=%s, email_mode=%s, production_mode=%s)",
        server.host,
        bound_port,
        server.use_tls,
        server.backend.accounts.email_adapter.mode_name,
        server.backend.accounts.production_mode,
    )

    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        logger.info("Shutdown signal %s received; stopping BI Antivirus backend...", signum)
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except Exception:
            pass

    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=1.0)
    finally:
        server.stop()
        logger.info("BI Antivirus backend stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
