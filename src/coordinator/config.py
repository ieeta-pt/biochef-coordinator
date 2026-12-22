"""Settings, read from the environment or from a .env file.

Every variable starts with COORDINATOR_. .env.example lists them.
"""

from pathlib import Path
from typing import Self

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ASYNC_DRIVER = "postgresql+psycopg://"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="COORDINATOR_",
        env_file=".env",
        # .env also holds the POSTGRES_ variables that Docker Compose reads.
        extra="ignore",
    )

    database_url: str = Field(
        description="Where Postgres is, as postgresql+psycopg://user:password@host:5432/database.",
    )

    # The researcher API
    oidc_issuers: list[str] = Field(
        default=["https://login.aai.lifescience-ri.eu/oidc/"],
        description="The identity providers whose ID tokens the researcher API accepts, by "
        "issuer, as a JSON list. LS Login by default.",
    )
    oidc_audience: str = Field(
        description="The editor's client id at those providers: the aud of the ID tokens.",
    )
    cors_origins: list[str] = Field(
        default=[],
        description="The editor's origins, as a JSON list: the only pages whose browser may call "
        "the researcher API.",
    )

    # The studies registry, over mTLS
    studies_url: str | None = Field(
        None,
        description="The studies registry's internal API, as https://host:port. Without it, no "
        "study document reaches a node.",
    )
    studies_client_cert_file: Path | None = Field(
        None, description="The coordinator's certificate for the studies registry, in PEM."
    )
    studies_client_key_file: Path | None = Field(None, description="Its private key, in PEM.")
    studies_ca_file: Path | None = Field(
        None, description="What the studies registry's certificate is checked against, in PEM."
    )

    # The site list
    site_list_registry: str | None = Field(
        None,
        description="The registry the signed site list is published to, as https://host. Without "
        "it, no node can be told apart, so the agent API answers none.",
    )
    site_list_public_key_file: Path | None = Field(
        None, description="The Ed25519 public key that signs the site list, in PEM."
    )
    site_list_refresh_seconds: int = Field(
        10, ge=1, description="Seconds between looks for a newer site list."
    )

    # Jobs
    poll_interval_seconds: int = Field(
        30,
        ge=1,
        le=300,
        description="Seconds a node waits between polls. A lease lasts three of them.",
    )
    max_deliveries: int = Field(
        10,
        ge=1,
        description="Polls that may hand a task to a node that never says it has it, before the "
        "task fails.",
    )
    max_missed_polls: int = Field(
        3,
        ge=1,
        description="Polls in a row in which a node does not list a task it had accepted, before "
        "the task fails.",
    )
    keep_ended_days: int = Field(
        30, ge=0, description="Days an ended job and its partials are kept."
    )
    max_partial_bytes: int = Field(
        32 * 1024 * 1024, ge=1, description="The largest encrypted partial a node may upload."
    )

    @field_validator("database_url")
    @classmethod
    def _uses_the_async_driver(cls, url: str) -> str:
        # Plain postgresql:// makes SQLAlchemy pick a synchronous driver, which
        # fails on the first query rather than at startup.
        if not url.startswith(ASYNC_DRIVER):
            raise ValueError(f"must start with {ASYNC_DRIVER}")
        return url

    @model_validator(mode="after")
    def _what_belongs_together(self) -> Self:
        if self.studies_url is not None:
            if not self.studies_url.startswith("https://"):
                raise ValueError("COORDINATOR_STUDIES_URL must start with https://")
            if None in (
                self.studies_client_cert_file,
                self.studies_client_key_file,
                self.studies_ca_file,
            ):
                raise ValueError(
                    "COORDINATOR_STUDIES_URL needs COORDINATOR_STUDIES_CLIENT_CERT_FILE, "
                    "COORDINATOR_STUDIES_CLIENT_KEY_FILE and COORDINATOR_STUDIES_CA_FILE"
                )
        if (self.site_list_registry is None) != (self.site_list_public_key_file is None):
            raise ValueError(
                "COORDINATOR_SITE_LIST_REGISTRY and COORDINATOR_SITE_LIST_PUBLIC_KEY_FILE go "
                "together"
            )
        return self
