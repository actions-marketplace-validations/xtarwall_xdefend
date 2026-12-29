"""XDefend: an in-app request guard. Observe or block (403/429), decoy routes, canary keys and honey records.
Pure Python, no dependencies, no network code: every request is checked inside your own process.

    from xdefend import create_guard
    guard = create_guard(mode="observe")   # or "block"
    app = guard.asgi(app)                   # FastAPI / Starlette / any ASGI app
    app.wsgi_app = guard.wsgi(app.wsgi_app) # Flask / any WSGI app
    # Django: MIDDLEWARE = ["xdefend.django.XDefendMiddleware", ...]
    decision = guard.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.5"})
"""

from .decoys import CANARY_LOCATIONS, DecoyGuard, canary_sha256, create_decoy_guard, mint_canaries
from .guard import Guard, create_guard, source_key, source_keys
from .rules import CONSOLE_TOGGLES, RULE_IDS, RULES, SPEC, match_rules, request_context
from .feeds import SIEM_COLUMNS, describe_feed_event, feed_severity, to_ecs, to_ocsf, to_siem_event
from .identity import avad_identity, hash_identity
from .avad import AVAD_CAPS, AVAD_RESPONSES, AVAD_SPEC, avad_inert, to_avad
from .identity_list import IDENTITY_LIST_FORMAT, IDENTITY_LIST_LIMITS, IdentityList, create_identity_list, is_identity_token

__version__ = "0.1.13"
__all__ = ["create_guard", "Guard", "create_decoy_guard", "DecoyGuard", "canary_sha256", "mint_canaries", "CANARY_LOCATIONS", "source_key", "source_keys",
           "RULES", "RULE_IDS", "CONSOLE_TOGGLES", "SPEC", "match_rules", "request_context",
           "feed_severity", "describe_feed_event", "to_ocsf", "to_ecs", "to_siem_event", "SIEM_COLUMNS",
           "hash_identity", "avad_identity", "to_avad", "avad_inert", "AVAD_SPEC", "AVAD_CAPS", "AVAD_RESPONSES",
           "create_identity_list", "IdentityList", "is_identity_token", "IDENTITY_LIST_FORMAT", "IDENTITY_LIST_LIMITS", "__version__"]
