"""HexOS <-> TrueNAS mapping.

Everything in here is the part of the server that encodes HexOS knowledge.
Only what public sources state is encoded; each rule cites its source. The
rest is NOT KNOWN YET and must be discovered on a real HexOS box (see
``scripts/discover_hexos_mapping.py`` and ``docs/mapping.md``). Do not fill it
in by guesswork: return an explicit "unknown" instead.
"""

from __future__ import annotations

from typing import Any

UNKNOWN = "unknown"

# Datasets TrueNAS/HexOS use internally. Hidden from "folder" views.
# ix-apps / .system / .ix-virt are TrueNAS internals (verified in TrueNAS docs).
INTERNAL_DATASET_MARKERS = ("/ix-apps", "/.system", "/.ix-virt", "/ix-applications")

# The HexOS agent itself runs as a TrueNAS app.
# - TrueNAS catalog, community train, app "hexos", image eshtek/hexos:latest:
#   https://github.com/truenas/apps/tree/master/ix-dev/community/hexos (app.yaml, ix_values.yaml)
# - "The hexos app in the TrueNAS Apps screen is HexOS itself. You do not need to update it.
#   HexOS installs its own updates.":
#   https://github.com/eshtek/hexos-docs/blob/main/troubleshooting/apps-common-questions.md
# After the server is claimed, HexOS replaces the catalog installer with "its own HexOS app"
# (truenas/apps hexos README), which older installs show as a "Custom App" (HexOS blog,
# 2026-11-24). So match on the image as well as the name.
HEXOS_APP_NAME = "hexos"
HEXOS_IMAGE_REPOSITORY = "eshtek/hexos"

# TrueNAS's generic container app ("Custom App" wizard, titled "iX App"). HexOS install scripts
# with "custom": true install through it: HexOS release notes 2026-11-20 say custom apps used to
# show "as 'iX App' with TrueNAS's generic icon", and the scripts' app_values follow the ix-app
# schema (https://github.com/eshtek/hexos-app-catalog, e.g. ark-survival-evolved.json).
IX_APP_CATALOG_NAME = "ix-app"

# Buddy Backup copies hosted for someone else land under "<pool>/hexos-backups/<token>":
# https://github.com/eshtek/hexos-docs/blob/main/features/backups/how-it-works.md
BUDDY_BACKUP_DATASET = "hexos-backups"


def _image_repository(image: str) -> str:
    repo = image.split("@", 1)[0]
    last = repo.rsplit("/", 1)[-1]
    if ":" in last:  # strip a tag, but not a registry port
        repo = repo[: len(repo) - len(last)] + last.split(":", 1)[0]
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if repo.startswith(prefix):
            repo = repo[len(prefix):]
    return repo


def app_images(app: dict[str, Any]) -> list[str]:
    workloads = app.get("active_workloads") or {}
    containers = workloads.get("container_details") or app.get("container_details") or []
    images = {c.get("image") for c in containers if isinstance(c, dict) and c.get("image")}
    images.update(i for i in workloads.get("images") or [] if isinstance(i, str))
    return sorted(images)


def is_hexos_app(app: dict[str, Any]) -> bool:
    """True if this TrueNAS app is the HexOS agent itself (see HEXOS_APP_NAME)."""
    if app.get("name") == HEXOS_APP_NAME:
        return True
    return any(_image_repository(i) == HEXOS_IMAGE_REPOSITORY for i in app_images(app))


def truenas_install_kind(app: dict[str, Any]) -> str:
    """How TrueNAS sees the app. This is TrueNAS-level fact, not a HexOS judgement.

    - ``compose_yaml``: custom_app=true ("Install via YAML" / custom Compose app)
    - ``ix_app``: the generic "Custom App" wizard app (catalog app "ix-app")
    - ``catalog``: a TrueNAS catalog app (metadata has name + train)
    """
    if app.get("custom_app"):
        return "compose_yaml"
    meta = app.get("metadata") or {}
    if meta.get("name") == IX_APP_CATALOG_NAME:
        return "ix_app"
    if meta.get("name") and meta.get("train"):
        return "catalog"
    return UNKNOWN


def app_management(app: dict[str, Any]) -> dict[str, Any]:
    """Describe who manages an app.

    ``hexos_managed`` is one of:

    - ``"hexos_itself"``: the HexOS agent app (sources at HEXOS_APP_NAME).
    - ``"unknown"``: everything else, Compose ("Install via YAML") apps included.
      - Catalog and ix-app apps: HexOS installs its curated apps as plain TrueNAS catalog apps
        under the catalog app's name (HexOS docs, troubleshooting/apps.md "Custom application name
        conflicts"), so in public sources they look the same as an app installed from the TrueNAS UI.
      - Compose apps: HexOS install scripts pass ``app_values`` "directly to TrueNAS's app
        installation API" using the TrueNAS apps' schemas, and custom scripts go through ix-app, so
        HexOS does not install apps as Compose YAML:
        https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md
        But TrueNAS's ``app.convert_to_custom`` turns an installed catalog app (one HexOS installed
        too) into a Compose app with ``custom_app=True``, so the flag doesn't prove where the app
        came from.

    TODO(hexos-mapping): find a marker that separates HexOS-installed catalog/ix-app apps from
    TrueNAS-UI installs. Check on a real box (scripts/discover_hexos_mapping.py):
    - ``app.query`` ``metadata`` / ``notes`` / rendered config of a HexOS-installed vs a
      TrueNAS-installed app: any HexOS-only key or value?
    - snapshots named ``hexos-app-{appId}-...`` with user properties ``hexos:app`` (documented in
      the install-script schema); they exist only for apps whose script declares snapshots
    - host paths under the configured HexOS locations, owned by user ``apps``
    """
    meta = app.get("metadata") or {}
    kind = truenas_install_kind(app)
    result: dict[str, Any] = {
        "truenas_custom_app": bool(app.get("custom_app")),
        "truenas_install_kind": kind,
    }
    if kind in ("catalog", "ix_app"):
        result["truenas_catalog_app"] = {k: meta.get(k) for k in ("name", "train", "version") if meta.get(k)}

    if is_hexos_app(app):
        result["hexos_managed"] = "hexos_itself"
        result["note"] = (
            "This app is HexOS itself (the agent that connects the box to the HexOS Command Deck). "
            "Don't update, edit or remove it in TrueNAS: HexOS installs its own updates."
        )
    elif kind == "compose_yaml":
        result["hexos_managed"] = UNKNOWN
        result["note"] = (
            "Custom Compose (\"Install via YAML\") app; its Compose YAML is the source of truth. HexOS doesn't "
            "install apps this way, but TrueNAS can convert an installed catalog app (including one from the "
            "HexOS catalog) into a custom app, so whether this one came from HexOS is not known."
        )
    else:
        result["hexos_managed"] = UNKNOWN
        result["note"] = (
            "HexOS installs its curated apps as ordinary TrueNAS catalog (or iX App) apps, so whether this "
            "one came from the HexOS catalog is not detected yet. If it did, change it in the HexOS "
            "dashboard, not via TrueNAS."
        )
    return result


def hexos_app_summary(apps: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Whether the HexOS agent app is installed, and its state.

    ``apps`` is None when ``app.query`` failed: then whether it's installed is unknown, not false.
    """
    if apps is None:
        return {"installed": UNKNOWN}
    found = [a for a in apps if is_hexos_app(a)]
    if not found:
        return {"installed": False}
    a = found[0]
    meta = a.get("metadata") or {}
    return {
        "installed": True,
        "app_name": a.get("name"),
        "state": a.get("state"),
        "truenas_install_kind": truenas_install_kind(a),
        # The catalog app's package version (e.g. "1.0.1"), not the HexOS release. TrueNAS's
        # human_version combines the upstream app version with it ("latest_1.0.1"), so it isn't used.
        "app_package_version": a.get("version") or meta.get("version"),
        "images": app_images(a),
    }


def hexos_version(system_info: dict[str, Any]) -> str:
    """The HexOS release version. Not exposed through the TrueNAS API as far as public sources show.

    What is known (see docs/mapping.md):
    - TrueNAS reads a vendor file ``/data/.vendor`` whose ``name`` is "HexOS" on HexOS boxes
      (``middlewared/utils/vendor.py``), but only the name, via the *private* method
      ``system.vendor.name``. No version.
    - The HexOS app runs ``eshtek/hexos:latest`` and updates itself, so the image tag carries no
      version. Its catalog package version (``hexos_app_summary``) is not the HexOS release.
    - HexOS release notes are dated (docs.hexos.com/release-notes/command-deck), not numbered. Docker
      Hub has matching dated tags ``build-prod-YYYY.MM.DD.<commit>``; ``latest`` shares its digest
      with the newest one, so the running image's digest identifies a build (needs a registry lookup).

    TODO(hexos-mapping): check on a real box whether the HexOS app's config (``HEXOS_IMAGE_TAG``
    env, ``retrieve_config``), its image (``app.image.query``: repo_digests, labels) or its notes
    expose a version. Until then: "unknown".
    """
    return UNKNOWN


def is_internal_dataset(name: str) -> bool:
    n = "/" + name
    return any(marker in n for marker in INTERNAL_DATASET_MARKERS)


def dataset_role(name: str) -> str | None:
    """A HexOS-specific role of a dataset, if a public source documents one."""
    # "<pool>/hexos-backups" and everything below it; not a pool, or a dataset deeper down, of that name.
    parts = name.split("/")
    if len(parts) >= 2 and parts[1] == BUDDY_BACKUP_DATASET:
        return "buddy_backup_hosting"
    return None


def is_hexos_folder(smb_share_names: list[str] | None) -> bool | str:
    """HexOS shows a dataset as a folder if and only if it has an SMB share.

    "Your shares appear in HexOS as folders. [...] a dataset that has no SMB share will not show
    up as a folder." - HexOS blog, 2026-11-24:
    https://github.com/eshtek/hexos-docs/blob/main/blog/2026-11-24-truenas-app-catalog.md

    TODO(hexos-mapping): verify on a real box that the folder name HexOS shows is the SMB share
    name (vs the dataset name), how HexOS treats disabled shares and shares on plain directories,
    and which of its "system folders" (Applications, Virtualization ...) are shared.

    ``smb_share_names`` is None when the SMB shares couldn't be read: then the answer is unknown.
    """
    if smb_share_names is None:
        return UNKNOWN
    return bool(smb_share_names)


def folder_mapping_status() -> dict[str, str]:
    return {
        "status": "partial",
        "detail": (
            "Per HexOS, a folder is a dataset with an SMB share; a dataset without one is not shown as a "
            "folder. hexos_folder=true marks those; it is \"unknown\" if the SMB shares couldn't be read. "
            "Not yet verified on a real box: which name HexOS shows "
            "(share or dataset), and how system folders such as Applications or Virtualization appear."
        ),
    }
