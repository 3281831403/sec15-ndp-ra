"""NDP router advertisement processing."""

from .router import (
    DEFAULT_POLICY,
    ERROR,
    PREFERENCES,
    POLICIES,
    STAGES,
    address_source,
    default_router,
    parse_ra,
    profile,
    run_ra,
    select_router,
)

__all__ = [
    "DEFAULT_POLICY",
    "ERROR",
    "PREFERENCES",
    "POLICIES",
    "STAGES",
    "address_source",
    "default_router",
    "parse_ra",
    "profile",
    "run_ra",
    "select_router",
]