"""The FastAPI application.

Run it with:

    uv run uvicorn coordinator.main:app --reload
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from importlib.metadata import version

import httpx2
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from coordinator import agent, db, edge, health, jobs, problems, researcher, sites, studies
from coordinator.config import Settings

SWEEP_EVERY_S = 10

logger = logging.getLogger(__name__)


async def sweep(app: FastAPI) -> None:
    """End what can no longer run and delete what was kept long enough, again and again."""
    while True:
        try:
            current = app.state.sites.current if app.state.sites else None
            async with app.state.sessions.begin() as session:
                gone = await jobs.sweep(session, current, app.state.settings)
            if gone:
                logger.info("deleted %d jobs past their keep period", gone)
        except Exception:
            logger.exception("the sweep failed, and is tried again")
        await asyncio.sleep(SWEEP_EVERY_S)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Settings are read when the app starts, not on import, so exporting the
    # OpenAPI document needs no configuration. pool_pre_ping replaces a
    # connection the database dropped (after a restart, say) before it is used, and
    # hide_parameters keeps what members sent out of the log when a query fails.
    settings = app.state.settings = Settings()
    logging.basicConfig(format="%(levelname)s:     %(name)s: %(message)s")
    logging.getLogger("coordinator").setLevel(logging.INFO)
    await db.migrate(settings.database_url)
    engine = app.state.engine = create_async_engine(
        settings.database_url, pool_pre_ping=True, hide_parameters=True
    )
    app.state.sessions = async_sessionmaker(engine, expire_on_commit=False)

    loops: list[Coroutine] = [sweep(app)]
    async with httpx2.AsyncClient(timeout=sites.TIMEOUT_S, follow_redirects=True) as registry:
        app.state.sites = None
        if settings.site_list_registry is None:
            logger.warning("COORDINATOR_SITE_LIST_REGISTRY is not set: no node can call")
        else:
            app.state.sites = sites.Sites(
                settings.site_list_registry,
                sites.load_key(settings.site_list_public_key_file),
                engine,
                registry,
                settings.site_list_refresh_seconds,
            )
            await app.state.sites.load()
            loops.append(app.state.sites.keep_fresh())
        to_studies = None
        if settings.studies_url is None:
            logger.warning("COORDINATOR_STUDIES_URL is not set: no study reaches a node")
        else:
            to_studies = httpx2.AsyncClient(
                base_url=settings.studies_url.rstrip("/"),
                verify=studies.tls(settings),
                timeout=studies.TIMEOUT_S,
                # It is never behind a proxy, whatever the environment says.
                trust_env=False,
            )
        app.state.studies = studies.Studies(to_studies)
        running = [asyncio.create_task(loop) for loop in loops]
        yield
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
        if to_studies is not None:
            await to_studies.aclose()
    await engine.dispose()


app = FastAPI(
    title="BioChef Coordinator",
    summary="Carries jobs, study documents and results between members and the nodes' agents.",
    version=version("biochef-coordinator"),
    lifespan=lifespan,
)
problems.install(app)
app.add_middleware(edge.BodyLimit)
app.add_middleware(edge.EditorCors)
app.include_router(health.router)
app.include_router(researcher.router)
app.include_router(agent.router)
