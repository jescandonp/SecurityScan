"""python -m warscan.ui: sirve la consola en 0.0.0.0:8088 DENTRO del contenedor.

El aislamiento lo da compose: el puerto solo se publica en 127.0.0.1 del host. Fuera de un
contenedor, use UI_BIND=127.0.0.1.
"""
import os

import uvicorn


def main() -> None:
    uvicorn.run("warscan.ui.app:create_app", factory=True, host=os.environ.get("UI_BIND", "0.0.0.0"),
                port=int(os.environ.get("UI_LISTEN_PORT", "8088")), proxy_headers=False, server_header=False,
                date_header=False, access_log=os.environ.get("UI_ACCESS_LOG", "0") == "1", workers=1)


if __name__ == "__main__":
    main()
