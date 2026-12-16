"""
Immich API client (server v3).

Only what iCloud Photo Sync needs. The API key travels in the x-api-key
header and is never logged; error messages carry the HTTP status, not the
response body.
"""
import datetime
import hashlib
import logging
import os
import urllib.parse

import requests

LOGGER = logging.getLogger(__name__)

SUPPORTED_MAJOR = 3
SECRET_LABEL = "immich_api_key"
_TIMEOUT = 20
# Videos can be several GB: connect fast, but give the transfer time
_UPLOAD_TIMEOUT = (20, 1800)

# API-key permissions each mode needs ("all" covers everything)
MODE_PERMISSIONS = {
    "scan": ("library.read", "library.update"),
    "upload": ("asset.upload", "asset.read", "asset.update", "album.read",
               "album.create", "albumAsset.create"),
}


class ImmichError(Exception):
    """kind: connection | auth | permission | not_found | server | invalid"""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def normalize_url(url):
    """Base URL without trailing slash or /api. Raises ImmichError."""
    url = (url or "").strip().rstrip("/")
    if url.endswith("/api"):
        url = url[:-4]
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ImmichError("invalid", "Immich URL must start with http:// or https://")
    return url


class ImmichClient:
    def __init__(self, url, api_key, timeout=_TIMEOUT):
        self.base = normalize_url(url) + "/api"
        if not api_key:
            raise ImmichError("auth", "No Immich API key configured")
        self.session = requests.Session()
        self.session.headers.update({"x-api-key": api_key, "Accept": "application/json"})
        self.timeout = timeout

    def _request(self, method, path, **kwargs):
        try:
            kwargs.setdefault("timeout", self.timeout)
            r = self.session.request(method, self.base + path, **kwargs)
        except requests.exceptions.SSLError as e:
            raise ImmichError("connection", "TLS error: %s" % e)
        except requests.exceptions.RequestException as e:
            raise ImmichError("connection", "Immich not reachable (%s)" % type(e).__name__)
        if r.status_code == 401:
            raise ImmichError("auth", "Immich rejected the API key (HTTP 401)")
        if r.status_code == 403:
            raise ImmichError("permission", "API key lacks a permission or admin rights (HTTP 403)")
        if r.status_code == 404:
            raise ImmichError("not_found", "Not found on the Immich server (HTTP 404): %s" % path)
        if r.status_code >= 400:
            raise ImmichError("server", "Immich answered HTTP %d for %s" % (r.status_code, path))
        if r.status_code == 204 or not r.content:
            return None
        try:
            return r.json()
        except ValueError:
            raise ImmichError("server", "Unexpected answer from %s — is this an Immich server?" % path)

    def server_version(self):
        v = self._request("GET", "/server/version")
        return "%s.%s.%s" % (v.get("major"), v.get("minor"), v.get("patch")), v.get("major")

    def me(self):
        return self._request("GET", "/users/me")

    def api_key_permissions(self):
        return (self._request("GET", "/api-keys/me") or {}).get("permissions") or []

    def libraries(self):
        return self._request("GET", "/libraries") or []

    def scan_library(self, library_id):
        self._request("POST", "/libraries/%s/scan" % urllib.parse.quote(library_id, safe=""))

    def bulk_upload_check(self, items):
        """items: [(id, sha1_hex)] -> {id: (action, asset_id, reason)}"""
        data = self._request("POST", "/assets/bulk-upload-check", json={
            "assets": [{"id": i, "checksum": c} for i, c in items]})
        return {r.get("id"): (r.get("action"), r.get("assetId"), r.get("reason"))
                for r in (data or {}).get("results", [])}

    def upload(self, path, filename, created_ms, sha1, live_video_id=None):
        """Upload one file. Returns (asset_id, status) — status "created"
        or "duplicate" (Immich already had a file with this checksum)."""
        when = _iso(created_ms) if created_ms else _iso(os.path.getmtime(path) * 1000)
        fields = {"fileCreatedAt": when, "fileModifiedAt": when, "filename": filename}
        if live_video_id:
            fields["livePhotoVideoId"] = live_video_id
        with open(path, "rb") as f:
            data = self._request(
                "POST", "/assets", data=fields,
                files={"assetData": (filename, f, "application/octet-stream")},
                headers={"x-immich-checksum": sha1}, timeout=_UPLOAD_TIMEOUT)
        return data.get("id"), data.get("status")

    def set_favorite(self, asset_ids):
        self._request("PUT", "/assets", json={"ids": list(asset_ids), "isFavorite": True})

    def asset_location(self, asset_id):
        """(metadata_extracted, lat, lon) — lat/lon None when Immich has none."""
        a = self._request("GET", "/assets/%s" % urllib.parse.quote(asset_id, safe="")) or {}
        exif = a.get("exifInfo") or {}
        return bool(exif.get("fileSizeInByte")), exif.get("latitude"), exif.get("longitude")

    def set_location(self, asset_id, lat, lon):
        self._request("PUT", "/assets/%s" % urllib.parse.quote(asset_id, safe=""),
                      json={"latitude": lat, "longitude": lon})

    def find_album(self, name):
        """Id of an owned album with exactly this name, or None."""
        albums = self._request("GET", "/albums", params={"name": name, "isOwned": "true"}) or []
        albums = [a for a in albums if a.get("albumName") == name]
        return albums[0]["id"] if albums else None

    def create_album(self, name):
        return self._request("POST", "/albums", json={"albumName": name})["id"]

    def add_to_album(self, album_id, asset_ids):
        """Add assets; ones already in the album are reported as errors by
        Immich and simply ignored. Raises not_found if the album is gone."""
        self._request("PUT", "/albums/%s/assets" % urllib.parse.quote(album_id, safe=""),
                      json={"ids": list(asset_ids)})


def _iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000.0, datetime.timezone.utc).isoformat()


def sha1_file(path):
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check(url, api_key, mode="scan"):
    """Connection test. Returns info for the UI, raises ImmichError."""
    client = ImmichClient(url, api_key)
    version, major = client.server_version()
    user = client.me() or {}
    perms = client.api_key_permissions()
    info = {
        "version": version,
        "user": user.get("name") or user.get("email") or "",
        "email": user.get("email") or "",
        "is_admin": bool(user.get("isAdmin")),
        "warnings": [],
        "libraries": [],
    }
    if major != SUPPORTED_MAJOR:
        info["warnings"].append(
            "Immich %s is not tested with this app (expected %d.x)." % (version, SUPPORTED_MAJOR))
    needed = MODE_PERMISSIONS.get(mode, ())
    if "all" not in perms:
        missing = [p for p in needed if p not in perms]
        if missing:
            info["warnings"].append("API key lacks permission: %s" % ", ".join(missing))
    if not info["is_admin"]:
        if mode == "scan":
            info["warnings"].append("Library scans need an API key of an Immich admin.")
    else:
        try:
            info["libraries"] = [
                {"id": lib.get("id"), "name": lib.get("name") or "",
                 "paths": lib.get("importPaths") or []}
                for lib in client.libraries()
            ]
        except ImmichError as e:
            info["warnings"].append(str(e))
    return info
