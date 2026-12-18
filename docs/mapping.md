# HexOS ↔ TrueNAS mapping

hexos-mcp speaks HexOS terms but reads the TrueNAS API. This page records what is known about how HexOS concepts show up in that API, where each finding comes from, and how to check the rest on a real box. The code that uses this knowledge is in [`src/hexos_mcp/hexos.py`](../src/hexos_mcp/hexos.py); open questions there are marked `TODO(hexos-mapping)`.

Only public sources are used: HexOS's docs, blog and public GitHub repositories, the TrueNAS app catalog, the TrueNAS middleware source and the TrueNAS forum. HexOS's private dashboard API is not used.

## Run the discovery script on your box

The script is read-only. It calls only TrueNAS query/read methods and writes one JSON file for you to review.

1. Use the same read-only TrueNAS user and API key as for the server (see the README). Some calls, such as `api_key.query` or the private `system.vendor.*` methods, may be refused for a read-only user. The script records the error and carries on.
2. From a checkout of this repository, on any machine that can reach the box (Python 3.11+, `pip install websockets`):

   ```sh
   export TRUENAS_HOST=<box>            # or TRUENAS_URL=wss://<box>/api/current
   export TRUENAS_USERNAME=mcp-readonly
   export TRUENAS_API_KEY_FILE=./api-key.txt
   export TRUENAS_CERT_FINGERPRINT=<sha256 fingerprint>
   PYTHONPATH=src python3 scripts/discover_hexos_mapping.py -o hexos-discovery.json
   ```

   The script stops at once if it can't connect or log in, so a wrong key doesn't use up TrueNAS's login rate limit.

3. **Review `hexos-discovery.json` before you share it.** Everything goes through the server's `redact()`. On top of that, the script replaces IP and MAC addresses, e-mail addresses, the box's hostname, host names in URLs other than well-known public services (a HexOS relay address keeps only `.relay.hexos.com`), serial numbers, host IDs, GUIDs and personal user names (`user-1`, …). It drops full names, home directories and password hashes. It keeps app, dataset, share and folder names, because those are what the mapping is about. Domain names that appear outside a URL (e.g. `VIRTUAL_HOST=nas.example.org`) are not caught. Rename anything you'd rather not share. The file is in `.gitignore`.

### What's in the file

- `summary`: the fields that answer the questions below, one line per app, dataset and SMB share.
- `hexos_mentions`: every key or string value that contains "hexos", with its JSON path. This is the quickest way to spot markers.
- `raw`: the full (sanitised) responses of `system.info`, `system.version`, `system.vendor.name`, `app.query` with `retrieve_config`, `app.image.query`, `pool.query`, `pool.dataset.query` with user properties, `sharing.smb.query`, `sharing.nfs.query`, `pool.snapshottask.query`, `replication.query`, `zfs.snapshot.query` for `hexos-*` snapshots, and non-builtin users, groups and API keys.

### What to look for

It helps a lot if you note which of your apps you installed from the HexOS catalog, which from the TrueNAS catalog and which via "Install via YAML", and which folders you created in HexOS.

**(a) Apps.** For each app, compare `custom_app`, `metadata` (`name`, `train`, `version`), `notes` and `config` between a HexOS-installed app and one installed in TrueNAS. Look for anything only the HexOS ones have, for example a key, label or env var with "hexos" in it, or host paths under your HexOS locations. Check whether `zfs.snapshot.query` lists `hexos-app-<app>-…` snapshots with `hexos:app` properties for your HexOS apps. Also check how the `hexos` app itself appears: its name, `custom_app`, `metadata` and image.

**(b) Folders.** For each folder you see in HexOS, find its dataset and SMB share. Is the name HexOS shows the share name or the last part of the dataset name? Look for `user_properties` or `comments` on those datasets, and for folders without a share. Check where the system folders (Applications, Virtualization, Downloads…) and your Settings > Locations paths live, and note your pool layout.

**(c) Version.** Note the HexOS version, if the dashboard shows one, and the TrueNAS version. Then look at `system.vendor.name`, the `hexos` app's `human_version`, `version`, `config` (`HEXOS_IMAGE_TAG`, `HEXOS_INSTALL`) and its entry in `app.image.query`.

## Findings so far

Confidence: **high** means a primary source states it directly. **Medium** means it is inferred from primary sources, or from a source that may be out of date. **Low** means a hint only.

### HexOS runs as a TrueNAS app

| Finding | Confidence | Source |
|---|---|---|
| HexOS is a TrueNAS app: catalog app `hexos`, Community train, version 1.0.1, image `eshtek/hexos:latest`. It needs TrueNAS 25.04.2.6 or newer, runs as root with host networking and the Docker socket, and keeps its data in an ixVolume `hexos_data`. Its portal port is 43706. | high | [truenas/apps `ix-dev/community/hexos`](https://github.com/truenas/apps/tree/master/ix-dev/community/hexos), [catalog page](https://apps.truenas.com/catalog/hexos_community/) |
| The catalog app sets env `SERVER_MODE=local`, `HEXOS_INSTALL=catalog` and `HEXOS_IMAGE_TAG=<tag>`. | high | [`templates/docker-compose.yaml`](https://github.com/truenas/apps/blob/master/ix-dev/community/hexos/templates/docker-compose.yaml) |
| The catalog app is an installer. After the server is claimed, "HexOS replaces this app with its own HexOS app and keeps the app's data". Older installs show the HexOS app as a "Custom App" in TrueNAS. | high | [hexos README in truenas/apps](https://github.com/truenas/apps/blob/master/ix-dev/community/hexos/README.md), [HexOS blog 2026-11-24](https://github.com/eshtek/hexos-docs/blob/main/blog/2026-11-24-truenas-app-catalog.md) |
| "The **hexos** app in the TrueNAS **Apps** screen is HexOS itself. You do not need to update it. HexOS installs its own updates." Its config has a `LOCAL_LAN_IP` setting. | high | [HexOS docs: apps common questions](https://github.com/eshtek/hexos-docs/blob/main/troubleshooting/apps-common-questions.md), [server address changed](https://github.com/eshtek/hexos-docs/blob/main/troubleshooting/server-address-changed.md) |
| HexOS can be added to an existing TrueNAS server. Pools, datasets, shares, users and apps stay as they are, and existing apps appear in HexOS. "HexOS manages your pools, shares, users and apps through the TrueNAS API." | high | [HexOS blog 2026-11-24](https://github.com/eshtek/hexos-docs/blob/main/blog/2026-11-24-truenas-app-catalog.md), [TrueNAS forum: HexOS App Launch](https://forums.truenas.com/t/hexos-app-launch/69150) |

**In the code:** an app named `hexos`, or one running an `eshtek/hexos` image, reports `hexos_managed: "hexos_itself"`. `system_overview` has a `hexos_app` block showing whether that app is installed and running.

### (a) How HexOS-installed apps look in TrueNAS

| Finding | Confidence | Source |
|---|---|---|
| HexOS installs apps from JSON "install scripts" in the public [eshtek/hexos-app-catalog](https://github.com/eshtek/hexos-app-catalog). A script's `app_values` is "passed directly to TrueNAS's app installation API" and follows the app's schema in the [TrueNAS apps repository](https://github.com/truenas/apps). | high | [install script schema](https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md) |
| So curated apps are ordinary TrueNAS catalog apps (trains `stable`/`community`), installed under the catalog app's name. A TrueNAS custom app named like a HexOS catalog app blocks the HexOS install. | high | [schema](https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md), [troubleshooting: name conflicts](https://github.com/eshtek/hexos-docs/blob/main/troubleshooting/apps.md), [hexos-shared `AppListing.train: "stable" \| "community"`](https://github.com/eshtek/hexos-shared/blob/main/eshtek/apps.ts) |
| Scripts with `"custom": true` (apps "that aren't in the default TrueNAS catalog") install through TrueNAS's generic `ix-app` ("Custom App" wizard, titled "iX App"). Their `app_values` use the ix-app shape (`image`, `envs`, `ports`, `storage`), and HexOS release notes say these apps used to show "as 'iX App' with TrueNAS's generic icon". | high (that it's ix-app: medium-high, inferred from the schema shape plus the release note) | [ark-survival-evolved.json](https://github.com/eshtek/hexos-app-catalog/blob/main/ark-survival-evolved.json), [ix-app](https://github.com/truenas/apps/tree/master/ix-dev/stable/ix-app), [release notes 2026-11-20](https://github.com/eshtek/hexos-docs/blob/main/release-notes/command-deck/2026-11-20.md) |
| HexOS does not create Compose ("Install via YAML") apps. | medium-high (inferred from the two rows above) | as above |
| But `custom_app: true` doesn't prove an app was installed in TrueNAS: `app.convert_to_custom` turns an installed catalog app, one HexOS installed included, into a Compose app. | high | [TrueNAS middleware `plugins/apps/custom_app.py` (`convert`)](https://github.com/truenas/middleware/blob/release/25.04.2/src/middlewared/middlewared/plugins/apps/custom_app.py) |
| Apps can be multi-instance (`$INSTANCE(name)`), with data under `$LOCATION(ApplicationsPerformance)/<app>/…` owned by user `apps`. | high | [hexos-app-catalog](https://github.com/eshtek/hexos-app-catalog), [schema](https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md) |
| HexOS app snapshots are named `hexos-app-{appId}-{id}-{timestamp}` and carry the user properties `hexos:purpose`, `hexos:app`, `hexos:snapshot_id` and `hexos:path`. The two newest are kept. They exist only for scripts that declare `snapshot`. | high | [schema, "How `snapshot` works"](https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md) |
| `app.query` entries have `custom_app`, `migrated`, `metadata` (the catalog app's `name`, `train`, `version`…), `notes`, `portals` and, with `retrieve_config`, `config`. | high | [TrueNAS middleware `api/v25_04_2/app.py` `AppEntry`](https://github.com/truenas/middleware/blob/release/25.04.2/src/middlewared/middlewared/api/v25_04_2/app.py), [`ix_apps/query.py`](https://github.com/truenas/middleware/blob/release/25.04.2/src/middlewared/middlewared/plugins/apps/ix_apps/query.py) |

**In the code:** `truenas_install_kind` is `compose_yaml`, `ix_app` or `catalog`. `hexos_managed` is `"unknown"` for catalog, ix-app and Compose apps, and `"hexos_itself"` only for the HexOS app.

**Still unknown:** a TrueNAS-side marker that tells a HexOS-installed catalog app from the same app installed in the TrueNAS UI. No public source names one, and HexOS seems to track its installs on its own side. Candidates to check with the script: `hexos-app-*` snapshots, HexOS-only keys in `metadata`, `notes` or `config`, and host paths under the HexOS locations.

### (b) What a HexOS folder is

| Finding | Confidence | Source |
|---|---|---|
| "Your shares appear in HexOS as folders. […] a dataset that has no SMB share will not show up as a folder." NFS, iSCSI, S3 and directory services are left alone. | high | [HexOS blog 2026-11-24](https://github.com/eshtek/hexos-docs/blob/main/blog/2026-11-24-truenas-app-catalog.md) |
| Each folder is its own ZFS dataset: hard links don't work between folders, a move between folders crosses datasets, and the key is exported from TrueNAS **Datasets** → the folder. | high | [HexOS docs: folders](https://github.com/eshtek/hexos-docs/blob/main/features/folders.md), [file browser](https://github.com/eshtek/hexos-docs/blob/main/features/file-browser.md) |
| New folders are encrypted by default with an autogenerated key kept in the TrueNAS key store, so they unlock at boot. A passphrase is optional. | high | [folders](https://github.com/eshtek/hexos-docs/blob/main/features/folders.md), [moving to new hardware](https://github.com/eshtek/hexos-docs/blob/main/troubleshooting/migrating/new-hardware.md) |
| Public and private folders map to share access. Private folders are limited to local (SMB) users created in HexOS, and private folder names are hidden on the network from users without access. Time Machine is a folder option. | high (the TrueNAS details of that are unverified) | [folders](https://github.com/eshtek/hexos-docs/blob/main/features/folders.md) |
| "Locations" (Settings > Locations) choose a folder per purpose: `ApplicationsPerformance`, `ApplicationsCapacity`, `Media`, `Photos`, `Music`, `Movies`, `Shows`, `Videos`, `Downloads`, `Documents`, `VirtualizationPerformance`, `VirtualizationCapacity`, `InstallMedia`, `VirtualDisks`. They are HexOS preferences, not TrueNAS state. Install scripts can mark a location root `network_share: true`. | high | [schema, Locations](https://github.com/eshtek/hexos-docs/blob/main/features/apps/install-scripts/reference/schema.md), [settings](https://github.com/eshtek/hexos-docs/blob/main/features/settings.md), [hexos-shared `preferences.ts`](https://github.com/eshtek/hexos-shared/blob/main/eshtek/preferences.ts) |
| Some names are reserved for system folders, for example "Downloads". VM disks live in a dataset called "Virtualization Virtual Disks", and HexOS manages "Virtualization Install Media" itself. | high | [folders](https://github.com/eshtek/hexos-docs/blob/main/features/folders.md), [replicating VMs](https://github.com/eshtek/hexos-docs/blob/main/community/community-guides/ReplicatingVirtualMachines.md), [repair access](https://github.com/eshtek/hexos-docs/blob/main/features/folders/repair-access.md) |
| System folders are private folders labelled "Applications" or "Virtualization"/"ix-virtualization". | medium (hexos-shared was last updated in March 2026) | [hexos-shared `common.ts` `isSystemFolder`](https://github.com/eshtek/hexos-shared/blob/main/eshtek/common.ts) |
| Buddy Backup copies stored for someone else live under `<pool>/hexos-backups/<token>`, in a read-only child dataset with a quota and a reservation. Each folder in them is named `bb-<code>`, and their snapshots are named `bb<connection>-YYYYMMDD-HHMMSS`. | high | [Buddy Backup: how it works](https://github.com/eshtek/hexos-docs/blob/main/features/backups/how-it-works.md) |

**In the code:** `list_folders`/`folder_details` mark `hexos_folder: true` for datasets with an SMB share on their mount point, and `"unknown"` if `sharing.smb.query` fails. `hexos_role: "buddy_backup_hosting"` marks `<pool>/hexos-backups` and the datasets below it. `list_folders` also lists SMB shares that point at a plain directory (`shares_not_on_a_dataset`).

**Still unknown:** whether HexOS shows the share name or the dataset name, how it treats disabled shares and shares on plain directories, whether it sets user properties or comments on folder datasets, and the default dataset layout HexOS creates on a fresh pool.

### (c) The HexOS version

| Finding | Confidence | Source |
|---|---|---|
| TrueNAS knows a "vendor" from `/data/.vendor` (JSON). `Vendors.HEXOS = "HexOS"` is one of its values. The middleware reads only its `name`, through the private methods `system.vendor.name` and `system.vendor.is_vendored`. A vendored box also opens a loopback listener used by "the vendor (HexOS) websocat tunnel". | high | [`utils/vendor.py`](https://github.com/truenas/middleware/blob/master/src/middlewared/middlewared/utils/vendor.py), [`plugins/system_vendor`](https://github.com/truenas/middleware/tree/master/src/middlewared/middlewared/plugins/system_vendor), [`main.py`](https://github.com/truenas/middleware/blob/master/src/middlewared/middlewared/main.py) |
| HexOS's unclaim docs: removing `/data/.vendor` makes the box "a standard TrueNAS system". The catalog installer "marks the server as a HexOS system". | high | [HexOS docs: reset](https://github.com/eshtek/hexos-docs/blob/main/features/settings/reset.md), [hexos README](https://github.com/truenas/apps/blob/master/ix-dev/community/hexos/README.md) |
| The HexOS app runs `eshtek/hexos:latest` and updates itself, so the tag it runs carries no version. The catalog app's version (1.0.1) is the package version, not the HexOS release. | high | [ix_values.yaml](https://github.com/truenas/apps/blob/master/ix-dev/community/hexos/ix_values.yaml) |
| Docker Hub also has dated build tags: `build-prod-YYYY.MM.DD.<commit>` (production), `build-staging-…`, `staging` and dev tags. On 2026-12-18, `latest` had the same digest as `build-prod-2026.12.15.8426ccd`. So the digest of the running image (`app.image.query` → `repo_digests`) identifies a production build, which matches HexOS's dated release notes. | medium (that the build tag is "the HexOS version" is inferred) | [Docker Hub tags API](https://hub.docker.com/v2/repositories/eshtek/hexos/tags?name=build-prod) |
| HexOS releases are dated ("Command Deck" release notes by date). "HexOS 1.0" shipped in April 2026; 1.1 is named for Buddy Backup. No public source shows a HexOS version number in TrueNAS. | high | [release notes](https://github.com/eshtek/hexos-docs/tree/main/release-notes/command-deck), [blog 2026-11-24](https://github.com/eshtek/hexos-docs/blob/main/blog/2026-11-24-truenas-app-catalog.md) |

**In the code:** `hexos_version` stays `"unknown"`. `system_overview.hexos_app` reports whether the HexOS app is installed (`"unknown"` if `app.query` fails) and running, and its package version (the app's `version`, not `human_version`), labelled as such. `system.vendor.name` isn't called by the server, because it's private and may be refused for a read-only user. The discovery script tries it.

**Still unknown:** whether the HexOS app's config (`HEXOS_IMAGE_TAG`), image labels or `/data/.vendor` hold a version, whether `app.image.query` exposes the digest to a read-only user, and whether `system.vendor.name` works for one. If the digest is the only clue, mapping it to a `build-prod-…` tag needs a Docker Hub lookup, which the server doesn't do.

### Sources checked

- HexOS docs, blog and release notes. The site renders client-side, so its public source repository [eshtek/hexos-docs](https://github.com/eshtek/hexos-docs) was read instead.
- [eshtek/hexos-app-catalog](https://github.com/eshtek/hexos-app-catalog) (install scripts), [eshtek/hexos-shared](https://github.com/eshtek/hexos-shared) (GPL-3.0 shared types, last updated March 2026), and [eshtek/apps](https://github.com/eshtek/apps), a fork of truenas/apps.
- TrueNAS: [truenas/apps](https://github.com/truenas/apps), [truenas/middleware](https://github.com/truenas/middleware), the [TrueNAS app catalog](https://apps.truenas.com/catalog/hexos_community/), and the [TrueNAS forum launch thread](https://forums.truenas.com/t/hexos-app-launch/69150).
- Reddit, the HexOS community forum and reviews (e.g. NAS Compares) had no API-level details.
