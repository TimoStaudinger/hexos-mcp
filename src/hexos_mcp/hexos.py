"""HexOS <-> TrueNAS mapping.

Everything in here is the part of the server that encodes HexOS knowledge.
Much of it is NOT KNOWN YET and must be discovered on a real HexOS box -
do not fill these in by guesswork. Each function returns an explicit
"unknown" rather than a plausible-looking guess.
"""

from __future__ import annotations

from typing import Any

UNKNOWN = "unknown"

# Datasets TrueNAS/HexOS use internally. Hidden from "folder" views.
# ix-apps / .system / .ix-virt are TrueNAS internals (verified in TrueNAS docs).
INTERNAL_DATASET_MARKERS = ("/ix-apps", "/.system", "/.ix-virt", "/ix-applications")


def app_management(app: dict[str, Any]) -> dict[str, Any]:
    """Describe who manages an app.

    TODO(hexos-mapping): find out how HexOS marks apps installed from its own
    catalog (curated "HexOS apps") vs apps a user installed via "Install via
    YAML" or the TrueNAS catalog. Candidates to check on a real box:
    ``app.metadata`` (train/catalog fields), ``custom_app``, labels in the
    rendered compose config, naming conventions. Until then ``hexos_managed``
    is "unknown".
    """
    return {
        "truenas_custom_app": bool(app.get("custom_app")),
        "hexos_managed": UNKNOWN,
        "note": (
            "Whether HexOS manages this app is not detected yet. If it was installed from the "
            "HexOS app catalog, change it in the HexOS dashboard, not via TrueNAS."
        ),
    }


def is_internal_dataset(name: str) -> bool:
    n = "/" + name
    return any(marker in n for marker in INTERNAL_DATASET_MARKERS)


def folder_mapping_status() -> dict[str, str]:
    """TODO(hexos-mapping): what is a HexOS "folder" in TrueNAS terms?

    Likely datasets plus SMB shares, but unverified: check on a real box which
    datasets HexOS creates for a folder, whether every folder is shared, and
    how HexOS names/labels them (user properties? comments?).
    """
    return {
        "status": "provisional",
        "detail": (
            "HexOS folders are not mapped yet. These are raw TrueNAS datasets with any SMB/NFS "
            "shares on the same path. Some may not correspond to HexOS folders."
        ),
    }


def hexos_version(system_info: dict[str, Any]) -> str:
    """TODO(hexos-mapping): find where (if anywhere) the HexOS version is exposed via the TrueNAS API."""
    return UNKNOWN
