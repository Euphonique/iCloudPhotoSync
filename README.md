# A little christmas present for all of you!🎄🎁♥️

## iCloud Sync is the successor of iCloud Photo Sync. Everything from iCloud Photo Sync 2.0 is included, and iCloud Drive support!
[https://github.com/Euphonique/iCloudSync](https://github.com/Euphonique/iCloudSync)

Maybe you ask yourself: Why a new app? This wasn't an easy decision for me. However, the old name wouldn't really fit anymore, and so much code has been rewritten and improved, and the UI has been updated as well.
If you don't need iCloud Drive, you can turn it off.
Maintaining two apps would also be more difficult, especially since many features would be duplicated and you would have had to sign in with Apple in both apps.


# Synology iCloud Photo Sync (Deprecated)
A native Synology DSM 7.2 package that automatically mirrors your iCloud photo library to your NAS — so your memories live on storage you own, not just on Apple's servers.
Runs as a proper DSM app with its own tile, settings UI, scheduler daemon, and DSM notifications. No Docker, no cron hacks, no SSH fiddling.

Built with the [SynoCommunity/spksrc](https://github.com/SynoCommunity/spksrc) cross-compilation framework.

<img width="928" height="537" alt="overview" src="https://github.com/user-attachments/assets/029344f9-c7df-4947-a967-44cded2bfd31" />


## Thanks for all the issue reports, commits and kind words. ♥️

## Features

- **iCloud Photostream, Albums & Shared Libraries** — incremental sync with deduplication via hardlinks
- **Immich integration** — upload photos straight into your Immich server (albums, favorites, Live Photos and locations included), or let Immich rescan an external library after each sync — see [Immich](#immich)
- **Multi-account** — several Apple IDs side by side, each with its own settings
- **Parallel downloads** — 1/2/4/6/8 configurable per account
- **Folder structure** — year / year-month / year-month-day / flat
- **Album folders** — Apple's folder tree is kept on disk and shown as a collapsible tree; a folder's checkbox selects every album below it
- **HEIC / JPG conversion** — keep originals, convert, or both
- **Live Photos** — optionally save the video part as `.MOV` next to the photo (same name, as Synology Photos and Apple's export expect)
- **Correct file dates** — every file gets the photo's capture date from iCloud, so photos without EXIF date (screenshots, messenger images) sort correctly in Synology Photos and Immich
- **Apple 2FA** via trusted-device push or SMS fallback
- **Native DSM UI** — built with SYNO.ux components
- **Notifications** — email (own SMTP) or webhook (JSON, ntfy, Discord) when an iCloud session expires
- **Multi-language** — English, German, Dutch and Simplified Chinese
- **Unprivileged** — runs as `iCloudPhotoSync`, not root

## Immich

Each iCloud account can be connected to an [Immich](https://immich.app) server in the **Immich** tab. Create an API key in Immich under *Account Settings → API Keys* and pick what happens after each sync:

| Action | Where the photos end up |
|---|---|
| **Nothing** | Target folder only (default) |
| **Rescan external library** | Target folder; Immich reads it as an external library and rescans it after every sync that wrote files. Needs the API key of an Immich admin. |
| **Upload to Immich** | Uploaded as original files into Immich's own storage. iCloud albums become Immich albums (an existing album with the same name is only added to, never changed), favorites and missing locations are carried over, Live Photos stay linked. |

With **Upload to Immich**, a copy stays in the target folder by default. Switch off *Keep a copy in the target folder* to have each file deleted once Immich has confirmed it — Immich is then the only copy on your NAS, so make sure it is part of your backup.

The API key belongs to an Immich user, so each iCloud account can upload to a different Immich user. For uploads the key needs the permissions `asset.upload`, `asset.read`, `asset.update`, `album.read`, `album.create` and `albumAsset.create` (or *all*); library scans need the key of an Immich admin. The connection test lists what is missing. Tested with Immich 3.4.

**Moving from an external library to uploads:** remove the external library in Immich *before* the first upload run. Nothing is lost either way, but until it is removed every photo shows up twice — Immich cannot recognise uploaded files as duplicates of external-library files.

## Prebuilt releases

You always find the latest version under releases:

[https://github.com/Euphonique/iCloudPhotoSync/releases/latest](https://github.com/Euphonique/iCloudPhotoSync/releases/latest)

## Building

### Standalone build (recommended)

No spksrc checkout required — just run the included build script:

```bash
./build.sh
```

The resulting `.spk` file is created in the project root (e.g. `iCloudPhotoSync-2.0.0.spk`).

### Building with spksrc

Alternatively, build via the full [spksrc](https://github.com/SynoCommunity/spksrc) cross-compilation framework:

1. Clone spksrc and set up the build environment (Docker recommended):
   ```bash
   git clone https://github.com/SynoCommunity/spksrc.git
   cd spksrc
   docker build -t spksrc .
   ```

2. Copy or symlink the package directory into your spksrc checkout:
   ```bash
   cp -r /path/to/iCloudPhotoSync-spksrc/spk/icloudphotosync spk/
   ```

3. Build:
   ```bash
   cd spk/icloudphotosync
   make arch-x64-7.2
   ```

The resulting `.spk` files land in `packages/`.

## Package structure (spksrc layout)

```
spk/icloudphotosync/
  Makefile                 spksrc package definition
  PLIST                    File list for SPK contents
  src/
    service-setup.sh       DSM lifecycle hooks (start/stop/install/upgrade)
    PACKAGE_ICON.PNG       Package icons
    PACKAGE_ICON_256.PNG
    requirements-pure.txt  Pins and hashes of the vendored Python packages
    bin/
      scheduler.py         Long-running daemon, triggers syncs per interval
      sync_runner.py       Single-sync entry point (UI sync-now button)
      move_runner.py       Target-folder migration helper
      heif/                Bundled HEIC conversion binaries (per architecture)
    lib/
      sync_engine.py       Core sync loop: list -> dedupe -> download -> verify -> Immich upload
      sync_manifest.py     SQLite state: synced files and Immich uploads per iCloud record
      icloud_client.py     iCloud API wrapper (pyicloud_ipd)
      immich_client.py     Immich API client (upload, albums, library scan)
      config_manager.py    Global + per-account config with atomic file locking
      notifier.py          DSM, email and webhook notifications
      heic_converter.py    HEIC -> JPG conversion with multi-backend fallback
      move_engine.py       Moves synced files when the target folder changes
      log_utils.py         Log files with secret redaction and retention
      handlers/            CGI request handlers
      vendor/              Bundled Python deps (pyicloud_ipd, srp, six, requests, urllib3, idna, certifi, charset_normalizer)
    app/                   DSM SPA — Ext.js + SYNO.ux components
    conf/
      privilege            run-as: package
      resource             data-share for /volume1/iCloudPhotos
```

## Requirements

- Synology DSM **7.2** or newer
- Python 3.8+ — the Python that ships with DSM 7.2 is used, no extra package needed
- An Apple ID with 2FA enabled
- **iCloud Advanced Data Protection (ADP) must be disabled** for iCloud Photos
- Optional: an [Immich](https://immich.app) server (v3) for the Immich integration

## Known limitations

### iCloud Advanced Data Protection (ADP)

If you have ADP enabled, this app cannot access your iCloud Photos. ADP encrypts photos end-to-end so only trusted Apple devices hold decryption keys.

**Workarounds:**
1. Disable ADP: *Settings -> Apple ID -> iCloud -> Advanced Data Protection -> Turn Off*
2. Enable temporary web access at [icloud.com](https://icloud.com) (grants ~1 hour API access)

### Shared Albums (legacy)

Sadly had to remove the Shared Albums feature from Settings, Albums tab, and sync engine. Legacy Shared Albums use a separate Apple API (sharedstreams.icloud.com) that is not accessible via CloudKit. Use the iCloud Shared Library (iOS 16+) feature instead.

## Privacy & security

- Apple password is **never stored permanently** — it is only held temporarily during the 2FA handshake, encrypted with PBKDF2-derived keys and HMAC-authenticated, and kept in RAM only (`/dev/shm`). It is discarded immediately after authentication completes.
- Session cookies stored under `/var/packages/iCloudPhotoSync/var/accounts/{id}/` with restrictive file permissions (owner-only)
- All API endpoints require a logged-in DSM user: every request is verified against DSM's `authenticate.cgi`, including the SynoToken when DSM's CSRF protection is enabled
- Immich API keys and SMTP passwords are stored encrypted, never sent back to the browser, and only ever sent to the server they were entered for
- No telemetry, no analytics, no phone-home


## License

[MIT](LICENSE). Vendored third-party code keeps its original license:
- [pyicloud_ipd](https://github.com/icloud-photos-downloader/pyicloud_ipd) — MIT
- [srp](https://github.com/cocagne/pysrp) — BSD

## Disclaimer

Not affiliated with or endorsed by Apple Inc. "Apple", "iCloud", and related marks are trademarks of Apple Inc.



<a href="https://www.star-history.com/?repos=euphonique%2Ficloudphotosync&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=euphonique/icloudphotosync&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=euphonique/icloudphotosync&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=euphonique/icloudphotosync&type=date&legend=top-left" />
 </picture>
</a>
