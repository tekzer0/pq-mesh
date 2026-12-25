"""pq-mesh plugin: post-quantum end-to-end encrypted messages. SPDX-License-Identifier: MIT

Imports are deferred into register() so the other modules can be tested without FastAPI.
"""


def register(reg) -> None:
    from .host import Host
    from .routes import init_routes, router
    from .service import PqService

    host = Host(reg)
    reg.add_router(router)
    reg.add_service("pqmesh", lambda ctx: PqService(host.attach(ctx), reg.config), lambda svc, ctx: init_routes(svc))
