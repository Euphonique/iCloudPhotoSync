"""
Config Handler — get/set sync configuration per account.

Actions:
  get         — Get sync config for an account
  set         — Update sync config fields
  set_album   — Toggle sync for a specific album
"""
import json
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

import config_manager
from sync_engine import SyncProgress, heal_stale_progress


def _sync_running(account_id):
    """Block config writes while a sync is active.

    Calls heal_stale_progress() so a crashed runner doesn't block writes
    even when the UI hasn't polled status yet.
    """
    try:
        p = SyncProgress.load(account_id)
        heal_stale_progress(p)
        return p.status in ("syncing", "starting")
    except Exception:
        return False


def handle(params):
    action = params.getvalue("action", "")

    # Every action except validate_path works on an account's files. Reject
    # unknown ids before any path is built from them, like the other
    # handlers do (see #80).
    if action != "validate_path":
        account_id = params.getvalue("account_id", "").strip()
        if account_id and not config_manager.get_account(account_id):
            return {"success": False, "error": {"code": 204, "message": "Account not found"}}

    if action == "get":
        return _get_config(params)
    if action == "set":
        return _set_config(params)
    if action == "set_album":
        return _set_album(params)
    if action == "validate_path":
        return _validate_path(params)
    if action == "reset_defaults":
        return _reset_defaults(params)
    if action == "reset_database":
        return _reset_database(params)

    return {"success": False, "error": {"code": 101, "message": "Unknown action"}}


def _get_config(params):
    account_id = params.getvalue("account_id", "").strip()
    if not account_id:
        return {"success": False, "error": {"code": 301, "message": "account_id required"}}

    config = config_manager.get_sync_config(account_id)

    # Include cached shared library availability so the UI can disable the toggle
    cache_path = os.path.join(config_manager.get_account_dir(account_id), "album_cache.json")
    try:
        with open(cache_path, "r") as f:
            cache = json.load(f)
        config["has_shared_library"] = cache.get("has_shared_library", False)
    except (FileNotFoundError, json.JSONDecodeError, KeyError):
        config["has_shared_library"] = False

    return {"success": True, "data": config}


def _validate_path(params):
    """Check if target path is writable and return filesystem diagnostics."""
    path = params.getvalue("path", "").strip()
    if not path:
        return {"success": False, "error": {"code": 301, "message": "path required"}}

    dsm_user = params.getvalue("dsm_user", "").strip()
    resolved = _resolve_share_path(path)
    resolved = _resolve_home_path(resolved, dsm_user)

    from sync_engine import _writable, _get_mount_info

    writable = _writable(resolved)
    if not writable:
        _grant_share_access(resolved)
        writable = _writable(resolved)
    mp, fstype, opts = _get_mount_info(resolved)

    import re
    share = re.match(r"^/volume\d+/([^/]+)", resolved or "")
    result = {
        "writable": writable,
        "mountpoint": mp,
        "fstype": fstype,
        # The UI grants the package user access to this share with the
        # admin's own DSM session (SYNO.Core.Share.Permission) — the package
        # itself cannot, as its scripts do not run as root
        "share": share.group(1) if share else "",
    }

    if not writable and fstype:
        no_acl = fstype.lower() in ("vfat", "exfat", "ntfs", "fuseblk", "msdos")
        result["no_acl_fs"] = no_acl

    return {"success": True, "data": result}


def _get_dsm_username():
    """Get the logged-in DSM username from the session cookie.

    synoscgi doesn't set REMOTE_USER, so we extract the session ID
    from the HTTP_COOKIE and query the Synology Auth API internally.
    """
    # Set by api.cgi after authenticate.cgi verified the session
    user = os.environ.get("ICS_DSM_USER", "") or \
        os.environ.get("REMOTE_USER", "") or os.environ.get("HTTP_X_SYNO_USER", "")
    if user:
        return user

    cookie_str = os.environ.get("HTTP_COOKIE", "")
    sid = ""
    for cookie_name in ("id", "smid", "did"):
        for part in cookie_str.split(";"):
            part = part.strip()
            if part.startswith(cookie_name + "="):
                sid = part[len(cookie_name) + 1:]
                break
        if sid:
            break

    if not sid:
        return ""

    import urllib.request
    remote_ip = os.environ.get("REMOTE_ADDR", "")
    apis = [
        "http://localhost:5000/webapi/entry.cgi?api=SYNO.Core.CurrentConnection&version=1&method=list&_sid=%s",
        "http://localhost:5001/webapi/entry.cgi?api=SYNO.Core.CurrentConnection&version=1&method=list&_sid=%s",
    ]
    for url_tpl in apis:
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(url_tpl % sid, timeout=5, context=ctx)
            result = json.loads(resp.read().decode("utf-8"))
            if result.get("success") and result.get("data"):
                items = result["data"].get("items", [])
                for item in items:
                    if item.get("from") == remote_ip:
                        return item.get("who", "")
                if items:
                    return items[0].get("who", "")
        except Exception:
            continue

    return ""


def _resolve_share_path(path):
    """Resolve FileChooser share-relative paths to real filesystem paths.

    FileChooser returns virtual paths without volume prefix:
      /photo/iCloud     → /volume2/photo/iCloud  (if share "photo" is on volume2)
      /volume1/...      → unchanged (already absolute)
      /home/...         → handled separately by _resolve_home_path()

    Uses synoshare to look up which volume a shared folder lives on.
    """
    if not path or path.startswith("/volume"):
        return path
    if path == "/home" or (path.startswith("/home/") and not path.startswith("/homes/")):
        return path

    parts = path.strip("/").split("/", 1)
    share_name = parts[0]
    if not share_name or "/" in share_name or ".." in share_name:
        return path
    sub_path = parts[1] if len(parts) > 1 else ""

    try:
        import subprocess
        result = subprocess.run(
            ["sudo", "/usr/syno/sbin/synoshare", "--get", share_name],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("Path"):
                real_share = line.split("[", 1)[-1].rstrip("]").strip()
                if real_share:
                    return os.path.join(real_share, sub_path) if sub_path else real_share
    except Exception:
        pass

    import glob
    for vol_path in sorted(glob.glob("/volume*/{}".format(share_name))):
        if os.path.isdir(vol_path):
            return os.path.join(vol_path, sub_path) if sub_path else vol_path

    return path


def _resolve_home_path(path, dsm_user=""):
    """Resolve FileChooser /home/... paths to real filesystem paths.

    Note: FileChooser "home" share maps to "homes" directory (plural).
    """
    if not path or path.startswith("/homes/") or (not path.startswith("/home/") and path != "/home"):
        return path
    if not dsm_user:
        dsm_user = _get_dsm_username()
    sub = path[5:].lstrip("/")
    if dsm_user:
        return os.path.join(config_manager.DEFAULT_VOLUME, "homes", dsm_user, sub)
    return path


def _grant_share_access(target_dir):
    """Grant the package user RW access to the shared folder containing target_dir.

    Extracts the top-level share name from the path and calls synoshare.
    Best-effort — failures are logged but don't block config saves.
    """
    if not target_dir or not target_dir.startswith("/volume"):
        return
    import re
    m = re.match(r"^/volume\d+/([^/]+)", target_dir)
    if not m:
        return
    share_name = m.group(1)
    try:
        import subprocess
        import logging
        subprocess.run(
            ["sudo", "/usr/syno/sbin/synoshare", "--setuser", share_name, "RW", "+", "iCloudPhotoSync"],
            capture_output=True, text=True, timeout=10
        )
        logging.getLogger(__name__).info("Granted RW access to share '%s'", share_name)
    except Exception:
        pass


def _set_config(params):
    account_id = params.getvalue("account_id", "").strip()
    if not account_id:
        return {"success": False, "error": {"code": 301, "message": "account_id required"}}

    if _sync_running(account_id):
        return {"success": False, "error": {"code": 305,
            "message": "Einstellungen k\u00f6nnen nicht ge\u00e4ndert werden, solange eine Synchronisation l\u00e4uft. Bitte stoppe den Sync zuerst."}}

    config_json = params.getvalue("config", "").strip()
    if not config_json:
        return {"success": False, "error": {"code": 302, "message": "config required"}}

    try:
        updates = json.loads(config_json)
    except json.JSONDecodeError:
        return {"success": False, "error": {"code": 303, "message": "Invalid JSON"}}

    # Frontend passes the logged-in DSM username explicitly because synoscgi
    # doesn't reliably expose it via env vars. Persist it on the account so
    # the background scheduler can resolve /home/... paths too.
    dsm_user = params.getvalue("dsm_user", "").strip()
    if dsm_user:
        config_manager.update_account(account_id, {"dsm_user": dsm_user})
    else:
        acc = config_manager.get_account(account_id) or {}
        dsm_user = acc.get("dsm_user", "")

    current = config_manager.get_sync_config(account_id)

    # Resolve FileChooser share-relative paths and /home/... paths at save time
    if "target_dir" in updates:
        updates["target_dir"] = _resolve_share_path(updates["target_dir"])
        resolved = _resolve_home_path(updates["target_dir"], dsm_user)
        if resolved.startswith("/home/") or resolved == "/home":
            return {"success": False, "error": {"code": 304,
                "message": "Cannot resolve home path — DSM username unknown. Pick a shared folder or reopen the app."}}
        # Only validate when the target actually changes. The UI sends the
        # full config on every save, so re-validating an unchanged (possibly
        # stale) path would block all other settings changes (see #67).
        if resolved != current.get("target_dir") and resolved.startswith("/volume"):
            from sync_engine import _volume_exists
            vol_mount = "/" + resolved.split("/")[1]
            if not _volume_exists(vol_mount):
                return {"success": False, "error": {"code": 305,
                    "message": "Volume %s does not exist on this NAS. "
                    "Please select a folder on an existing volume." % vol_mount}}
        updates["target_dir"] = resolved

    # Target dir change policy is decided by the UI and passed via
    # `target_action`: "clear" (re-download everything, original behavior),
    # "move" (keep manifest — caller will launch /move handler after save),
    # or empty (no existing data, plain save).
    if "target_dir" in updates and updates["target_dir"] != current.get("target_dir"):
        target_action = params.getvalue("target_action", "").strip()
        import sync_manifest
        if target_action == "clear":
            sync_manifest.clear_all(account_id)
        elif target_action == "move":
            pass  # files will be relocated by move_runner; manifest gets updated per file
        else:
            try:
                stats = sync_manifest.get_stats(account_id)
            except Exception:
                stats = {"total_synced": 0}
            if stats.get("total_synced", 0) > 0:
                return {"success": False, "error": {"code": 306,
                    "message": "target_action required",
                    "target_dir_changed": True,
                    "old_target_dir": current.get("target_dir", ""),
                    "new_target_dir": updates["target_dir"],
                    "manifest_total": stats.get("total_synced", 0)}}
            # Empty manifest: nothing to move; just save.

    for k, v in updates.items():
        if isinstance(v, dict) and isinstance(current.get(k), dict):
            current[k].update(v)
        else:
            current[k] = v
    config_manager.save_sync_config(account_id, current)

    if "target_dir" in updates:
        _grant_share_access(updates["target_dir"])

    return {"success": True, "data": current}


def _set_album(params):
    account_id = params.getvalue("account_id", "").strip()
    if not account_id:
        return {"success": False, "error": {"code": 301, "message": "account_id required"}}

    if _sync_running(account_id):
        return {"success": False, "error": {"code": 305,
            "message": "Albenauswahl kann nicht ge\u00e4ndert werden, solange eine Synchronisation l\u00e4uft. Bitte stoppe den Sync zuerst."}}

    album_name = params.getvalue("album", "").strip()
    if not album_name:
        return {"success": False, "error": {"code": 311, "message": "album required"}}

    enabled = params.getvalue("enabled", "true").strip().lower() in ("true", "1", "yes")
    album_type = params.getvalue("album_type", "user").strip()
    library = params.getvalue("library", "").strip() or None

    config = config_manager.set_album_sync(account_id, album_name, enabled, library=library)
    return {"success": True, "data": {"album": album_name, "enabled": enabled}}


def _reset_defaults(params):
    account_id = params.getvalue("account_id", "").strip()
    if not account_id:
        return {"success": False, "error": {"code": 301, "message": "account_id required"}}

    if _sync_running(account_id):
        return {"success": False, "error": {"code": 305,
            "message": "Cannot reset while a sync is running."}}

    current = config_manager.get_sync_config(account_id)
    defaults = config_manager.get_sync_config("__nonexistent__")
    defaults["target_dir"] = current.get("target_dir", defaults["target_dir"])
    defaults["albums"]["selected"] = current.get("albums", {}).get("selected", {})
    sl_selected = current.get("shared_library", {}).get("selected")
    if sl_selected:
        defaults.setdefault("shared_library", {})["selected"] = sl_selected
    # Keep the album key migration marker with the selections it describes
    for section in ("albums", "shared_library"):
        version = current.get(section, {}).get("key_version")
        if version:
            defaults.setdefault(section, {})["key_version"] = version
    config_manager.save_sync_config(account_id, defaults)
    return {"success": True, "data": defaults}


def _reset_database(params):
    account_id = params.getvalue("account_id", "").strip()
    if not account_id:
        return {"success": False, "error": {"code": 301, "message": "account_id required"}}

    if _sync_running(account_id):
        return {"success": False, "error": {"code": 305,
            "message": "Cannot reset while a sync is running."}}

    import sync_manifest
    sync_manifest.clear_all(account_id)
    return {"success": True}
