"""
Immich Handler — Immich connection of one iCloud account.

Actions:
  get   — Settings (the API key is never returned) and the last scan result
  set   — Save settings; an empty API key keeps the stored one
  test  — Check the submitted settings: version, user, permissions, libraries
  failed — Files that could not be uploaded after several attempts
  retry  — Try those files again on the next sync
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

import config_manager
import immich_client


def handle(params):
    action = params.getvalue("action", "")
    account_id = params.getvalue("account_id", "").strip()
    if not account_id or not config_manager.get_account(account_id):
        return {"success": False, "error": {"code": 301, "message": "Unknown account"}}
    if action == "get":
        return _get(account_id)
    if action == "set":
        return _set(account_id, params)
    if action == "test":
        return _test(account_id, params)
    if action == "failed":
        import sync_manifest
        return {"success": True, "data": {"files": sync_manifest.immich_failed(account_id)}}
    if action == "retry":
        import sync_manifest
        return {"success": True, "data": {"count": sync_manifest.immich_retry_failed(account_id)}}
    return {"success": False, "error": {"code": 101, "message": "Unknown action"}}


def _public(account_id, settings):
    data = {k: v for k, v in settings.items() if k != "api_key_enc"}
    data["has_api_key"] = bool(settings.get("api_key_enc"))
    data["state"] = config_manager.get_immich_state(account_id)
    return data


def _get(account_id):
    return {"success": True, "data": _public(account_id, config_manager.get_immich_settings(account_id))}


def _parse(account_id, params):
    """Validate submitted settings. Returns (settings, new_api_key, error)."""
    try:
        data = json.loads(params.getvalue("settings", "") or "{}")
    except ValueError:
        return None, None, "Invalid settings"
    settings = config_manager.get_immich_settings(account_id)

    mode = data.get("mode", "off")
    if mode not in config_manager.IMMICH_MODES:
        return None, None, "Invalid mode"
    settings["mode"] = mode
    url = str(data.get("url", "")).strip()
    if url:
        try:
            url = immich_client.normalize_url(url)
        except immich_client.ImmichError as e:
            return None, None, str(e)
    new_key = str(data.get("api_key", "")).strip() or None
    # The stored key only ever goes to the server it was entered for —
    # otherwise changing the URL would hand it to whatever host is entered
    if url != settings["url"] and not new_key:
        settings["api_key_enc"] = ""
    settings["url"] = url
    settings["library_id"] = str(data.get("library_id", "")).strip()
    settings["library_name"] = str(data.get("library_name", "")).strip()[:200]
    for flag in ("sync_albums", "sync_favorites", "sync_location", "keep_local_copy"):
        if flag in data:
            settings[flag] = bool(data[flag])
    if data.get("clear_api_key"):
        settings["api_key_enc"] = ""
    return settings, new_key, None


def _api_key(settings, new_key):
    if new_key:
        return new_key
    return config_manager.decrypt_secret(immich_client.SECRET_LABEL, settings.get("api_key_enc")) or ""


def _set(account_id, params):
    settings, new_key, error = _parse(account_id, params)
    if error:
        return {"success": False, "error": {"code": 402, "message": error}}
    if new_key:
        settings["api_key_enc"] = config_manager.encrypt_secret(immich_client.SECRET_LABEL, new_key)
    if settings["mode"] == "scan" and not (
            settings["url"] and settings["api_key_enc"] and settings["library_id"]):
        return {"success": False, "error": {"code": 402, "message":
            "Library scan needs URL, API key and a library"}}
    if settings["mode"] == "upload" and not (settings["url"] and settings["api_key_enc"]):
        return {"success": False, "error": {"code": 402, "message":
            "Upload needs URL and API key"}}
    config_manager.save_immich_settings(account_id, settings)
    return {"success": True, "data": _public(account_id, settings)}


def _test(account_id, params):
    """Test with the form values, saved or not."""
    settings, new_key, error = _parse(account_id, params)
    if error:
        return {"success": False, "error": {"code": 402, "message": error}}
    if not settings["url"]:
        return {"success": False, "error": {"code": 402, "message": "Immich URL required"}}
    try:
        info = immich_client.check(settings["url"], _api_key(settings, new_key), settings["mode"])
    except immich_client.ImmichError as e:
        return {"success": False, "error": {"code": 403, "message": str(e)}}
    return {"success": True, "data": info}
