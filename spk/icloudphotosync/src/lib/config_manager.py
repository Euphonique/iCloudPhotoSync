"""
Config Manager — reads/writes JSON config for iCloud Photo Sync.

Config is stored at /var/packages/iCloudPhotoSync/var/config.json
Per-account data is in /var/packages/iCloudPhotoSync/var/accounts/{account_id}/
"""
import contextlib
import json
import os
import threading
import uuid

try:
    import fcntl
except ImportError:  # Windows dev boxes
    fcntl = None

_config_tlock = threading.Lock()


def _detect_default_volume():
    """Find the first available /volumeN on this NAS.

    Most Synology boxes use /volume1 but some (e.g. after pool migration)
    only have /volume2 or /volume3.  We scan for the lowest-numbered
    volume directory that actually exists.
    """
    try:
        import glob
        vols = sorted(glob.glob("/volume[0-9]*"))
        for v in vols:
            if os.path.isdir(v) and not v.endswith("USB") and "@" not in v:
                return v
    except Exception:
        pass
    return "/volume1"


DEFAULT_VOLUME = _detect_default_volume()


def _detect_default_target_dir():
    """Locate the iCloudPhotos share the package created on install.

    DSM's data-share resource creates it on the volume the package is
    installed on, which is not necessarily the first volume (see #78).
    """
    import glob
    import re
    for path in sorted(glob.glob("/volume[0-9]*/iCloudPhotos")):
        if os.path.isdir(path):
            return path
    # Share not visible (yet) — fall back to the package's own volume
    try:
        real = os.path.realpath("/var/packages/iCloudPhotoSync/target")
        m = re.match(r"^(/volume\d+)/", real)
        if m and os.path.isdir(m.group(1)):
            return m.group(1) + "/iCloudPhotos"
    except OSError:
        pass
    return DEFAULT_VOLUME + "/iCloudPhotos"


DEFAULT_TARGET_DIR = _detect_default_target_dir()


PKG_VAR = os.environ.get(
    "SYNOPKG_PKGVAR",
    "/var/packages/iCloudPhotoSync/var"
)

CONFIG_FILE = os.path.join(PKG_VAR, "config.json")
ACCOUNTS_DIR = os.path.join(PKG_VAR, "accounts")


def _ensure_dirs():
    os.makedirs(PKG_VAR, exist_ok=True)
    os.makedirs(ACCOUNTS_DIR, exist_ok=True)


def atomic_write_json(path, data, indent=None):
    """Write JSON to path atomically: temp file + fsync + rename.

    Multiple CGI handlers and the scheduler can hit the same JSON file
    concurrently. A direct overwrite leaves a window where another reader
    sees a truncated or empty file. os.replace is atomic on POSIX.
    """
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        if indent is not None:
            json.dump(data, f, indent=indent)
        else:
            json.dump(data, f)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, path)


@contextlib.contextmanager
def _locked(lock_path):
    """Serialise read-modify-write cycles across threads AND processes.

    Two accounts updating different fields of config.json concurrently would
    otherwise produce lost updates: both read the same base, each writes back
    its own change, second writer wins. The threading.Lock covers in-process
    parallel scheduler threads; fcntl.flock covers CGI handlers running in
    sibling processes.
    """
    _ensure_dirs()
    _config_tlock.acquire()
    fd = None
    try:
        if fcntl is not None:
            try:
                fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    fd = None
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        _config_tlock.release()


def load_config():
    _ensure_dirs()
    if os.path.isfile(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            # Corrupted (e.g. concurrent write before atomic_write_json
            # was introduced). Fall back to defaults rather than crash.
            pass
    return {"accounts": [], "log_level": "INFO"}


def save_config(config):
    _ensure_dirs()
    atomic_write_json(CONFIG_FILE, config, indent=2)


def get_accounts():
    config = load_config()
    return config.get("accounts", [])


def get_account(account_id):
    for acc in get_accounts():
        if acc["id"] == account_id:
            return acc
    return None


def new_account_id():
    return str(uuid.uuid4())[:8]


def add_account(apple_id, account_id=None):
    account_id = account_id or new_account_id()
    with _locked(CONFIG_FILE + ".lock"):
        config = load_config()
        account = {
            "id": account_id,
            "apple_id": apple_id,
            "status": "pending_2fa",
            "photo_count": 0,
            "added": None,
        }
        config.setdefault("accounts", []).append(account)
        save_config(config)

    # Create per-account directory for session data
    account_dir = os.path.join(ACCOUNTS_DIR, account_id)
    os.makedirs(account_dir, exist_ok=True)

    return account


def update_account(account_id, updates):
    with _locked(CONFIG_FILE + ".lock"):
        config = load_config()
        for acc in config.get("accounts", []):
            if acc["id"] == account_id:
                acc.update(updates)
                save_config(config)
                return acc
    return None


def remove_account(account_id):
    with _locked(CONFIG_FILE + ".lock"):
        config = load_config()
        accounts = config.get("accounts", [])
        config["accounts"] = [a for a in accounts if a["id"] != account_id]
        save_config(config)

    # Clean up per-account directory
    import shutil
    account_dir = get_account_dir(account_id)
    if os.path.isdir(account_dir):
        shutil.rmtree(account_dir, ignore_errors=True)


_ACCOUNT_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _check_account_id(account_id):
    """Reject account ids that could escape ACCOUNTS_DIR.

    Real ids are uuid4()[:8]; anything with path separators or dots comes
    from a crafted request and must never reach os.path.join (see #80).
    """
    if (not isinstance(account_id, str) or not account_id
            or len(account_id) > 64
            or not set(account_id) <= _ACCOUNT_ID_CHARS):
        raise ValueError("Invalid account id")
    return account_id


def get_account_dir(account_id):
    return os.path.join(ACCOUNTS_DIR, _check_account_id(account_id))


# --- Temporary password storage for pending 2FA ---
# Stored in /dev/shm (tmpfs / RAM-only) so the password never touches disk.
# Falls back to the per-account directory when /dev/shm is unavailable.
# Encryption: PBKDF2-derived keystream with random salt + HMAC-SHA256
# authentication. The key is derived from machine-id + account-id + a
# 16-byte random salt, so every encryption produces different ciphertext
# and the file alone is useless without the machine identity.

import hashlib
import hmac

_SHM_DIR = "/dev/shm"
_MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/synoinfo.conf")

_PBKDF2_ITERATIONS = 100_000
_SALT_LEN = 16
_HMAC_LEN = 32


def _pending_pw_path(account_id):
    _check_account_id(account_id)
    if os.path.isdir(_SHM_DIR):
        return os.path.join(_SHM_DIR, "icloudphotosync_pw_%s" % account_id)
    return os.path.join(ACCOUNTS_DIR, account_id, ".pending_pw")


def _get_machine_id():
    for path in _MACHINE_ID_PATHS:
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError:
            continue
    return ""


def _derive_keys(account_id, salt):
    seed = ("icloudphotosync:%s:%s" % (_get_machine_id(), account_id)).encode()
    key_block = hashlib.pbkdf2_hmac("sha256", seed, salt, _PBKDF2_ITERATIONS, dklen=64)
    return key_block[:32], key_block[32:]


def _keystream_encrypt(data, key):
    out = bytearray()
    for i in range(0, len(data), 32):
        block_key = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
        chunk = data[i:i + 32]
        out.extend(b ^ block_key[j] for j, b in enumerate(chunk))
    return bytes(out)


def save_pending_password(account_id, password):
    """Store password encrypted temporarily while waiting for 2FA."""
    pw_file = _pending_pw_path(account_id)
    if not pw_file.startswith(_SHM_DIR):
        os.makedirs(os.path.join(ACCOUNTS_DIR, account_id), exist_ok=True)

    salt = os.urandom(_SALT_LEN)
    enc_key, hmac_key = _derive_keys(account_id, salt)
    ciphertext = _keystream_encrypt(password.encode("utf-8"), enc_key)
    mac = hmac.new(hmac_key, salt + ciphertext, "sha256").digest()

    fd = os.open(pw_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(salt)
        f.write(mac)
        f.write(ciphertext)


def get_pending_password(account_id):
    """Retrieve and decrypt temporarily stored password, or None."""
    pw_file = _pending_pw_path(account_id)
    try:
        with open(pw_file, "rb") as f:
            blob = f.read()
    except FileNotFoundError:
        return None

    if len(blob) < _SALT_LEN + _HMAC_LEN + 1:
        return None

    salt = blob[:_SALT_LEN]
    stored_mac = blob[_SALT_LEN:_SALT_LEN + _HMAC_LEN]
    ciphertext = blob[_SALT_LEN + _HMAC_LEN:]

    enc_key, hmac_key = _derive_keys(account_id, salt)
    expected_mac = hmac.new(hmac_key, salt + ciphertext, "sha256").digest()
    if not hmac.compare_digest(stored_mac, expected_mac):
        return None

    plaintext = _keystream_encrypt(ciphertext, enc_key)
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        return None


def clear_pending_password(account_id):
    """Remove temporarily stored password."""
    pw_file = _pending_pw_path(account_id)
    try:
        os.remove(pw_file)
    except FileNotFoundError:
        pass


# --- Persistent secrets in config.json (e.g. SMTP password) ---
# Same scheme as the pending password, keyed by a label instead of an
# account id. Not a vault: anyone with root and the machine id can decrypt,
# but config.json alone (backups, copies) does not reveal the secret.

def encrypt_secret(label, plaintext):
    import base64
    salt = os.urandom(_SALT_LEN)
    enc_key, hmac_key = _derive_keys("secret:" + label, salt)
    ciphertext = _keystream_encrypt(plaintext.encode("utf-8"), enc_key)
    mac = hmac.new(hmac_key, salt + ciphertext, "sha256").digest()
    return base64.b64encode(salt + mac + ciphertext).decode("ascii")


def decrypt_secret(label, token):
    """Inverse of encrypt_secret; None if missing, corrupt or foreign."""
    import base64
    try:
        blob = base64.b64decode(token or "")
    except (ValueError, TypeError):
        return None
    if len(blob) < _SALT_LEN + _HMAC_LEN + 1:
        return None
    salt = blob[:_SALT_LEN]
    stored_mac = blob[_SALT_LEN:_SALT_LEN + _HMAC_LEN]
    ciphertext = blob[_SALT_LEN + _HMAC_LEN:]
    enc_key, hmac_key = _derive_keys("secret:" + label, salt)
    expected_mac = hmac.new(hmac_key, salt + ciphertext, "sha256").digest()
    if not hmac.compare_digest(stored_mac, expected_mac):
        return None
    try:
        return _keystream_encrypt(ciphertext, enc_key).decode("utf-8")
    except UnicodeDecodeError:
        return None


# --- Per-account sync configuration ---

def _sync_config_path(account_id):
    return os.path.join(get_account_dir(account_id), "sync_config.json")


def get_sync_config(account_id):
    """Get sync configuration for an account."""
    path = _sync_config_path(account_id)
    defaults = {
        "target_dir": DEFAULT_TARGET_DIR,
        "photostream": {
            "enabled": True,
            "folder_structure": "year_month",  # year_month_day, year_month, year, flat
        },
        "albums": {
            "enabled": True,
            "folder_structure": "flat",  # year_month_day, year_month, year, flat
            "selected": {},  # album_name -> True/False
            "deduplicate_hardlinks": True,  # hardlink instead of re-downloading duplicates
        },
        "shared_library": {
            "enabled": False,
            "folder_structure": "year_month",
        },
        "filenames": "original",  # original, date_based
        "conflict": "skip",  # skip, overwrite, rename
        "formats": "original",  # original, jpg_only, both
        "jpg_quality": 85,  # 10-100, JPEG quality for HEIC conversion
        "format_folders": False,  # separate HEIC/JPG subfolders
        "live_photos": False,  # also save Live Photo videos as <name>.MOV
        "parallel_downloads": 4,  # 1, 2, 4, 8
        "sync_interval_hours": 6,
    }

    try:
        with open(path, "r") as f:
            saved = json.load(f)
        # Merge saved over defaults (keeps new defaults for missing keys)
        for k, v in saved.items():
            if isinstance(v, dict) and isinstance(defaults.get(k), dict):
                defaults[k].update(v)
            else:
                defaults[k] = v
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    return _migrate_sources(defaults)


def _migrate_sources(config):
    """Albums-tab ticks are the only "what to sync" switches since 1.10.

    Before, "All Photos" of the own library was ticked in the Albums tab but
    only photostream.enabled (Settings) counted, and albums.enabled switched
    all ticked albums off. Fold both into the ticks once; derived from the
    old fields only, so it is stable until the next save persists it.
    """
    if config.get("sources_version", 1) >= 2:
        return config
    albums = config.setdefault("albums", {})
    selected = albums.setdefault("selected", {})
    if not albums.get("enabled", True):
        for name in selected:
            selected[name] = False
    selected["All Photos"] = bool(config.get("photostream", {}).get("enabled", True))
    albums["enabled"] = True
    config["sources_version"] = 2
    return config


IMMICH_MODES = ("off", "scan", "upload")


def get_immich_settings(account_id):
    """Immich settings of an account. Kept out of sync_config.json, which
    the settings tab rewrites as a whole and returns to the browser."""
    settings = {"mode": "off", "url": "", "api_key_enc": "",
                "library_id": "", "library_name": "",
                # upload mode: what to carry over besides the file
                "sync_albums": True, "sync_favorites": True, "sync_location": True,
                # off: delete the file in the target folder once Immich has it
                "keep_local_copy": True}
    try:
        with open(os.path.join(get_account_dir(account_id), "immich.json"), "r") as f:
            saved = json.load(f)
        settings.update({k: v for k, v in saved.items() if k in settings})
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    if settings["mode"] not in IMMICH_MODES:
        settings["mode"] = "off"
    return settings


def save_immich_settings(account_id, settings):
    os.makedirs(get_account_dir(account_id), exist_ok=True)
    atomic_write_json(os.path.join(get_account_dir(account_id), "immich.json"), settings, indent=2)


def get_immich_state(account_id):
    """Outcome of the last Immich action after a sync (written by the engine)."""
    try:
        with open(os.path.join(get_account_dir(account_id), "immich_state.json"), "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_immich_state(account_id, state):
    atomic_write_json(os.path.join(get_account_dir(account_id), "immich_state.json"), state)


def save_sync_config(account_id, config):
    """Save sync configuration for an account."""
    os.makedirs(get_account_dir(account_id), exist_ok=True)
    path = _sync_config_path(account_id)
    atomic_write_json(path, config, indent=2)


def set_album_sync(account_id, album_name, enabled, library=None):
    """Toggle sync for a specific album."""
    with _locked(_sync_config_path(account_id) + ".lock"):
        config = get_sync_config(account_id)
        if library == "shared":
            config.setdefault("shared_library", {}).setdefault("selected", {})[album_name] = enabled
        else:
            config["albums"]["selected"][album_name] = enabled
        save_sync_config(account_id, config)
    return config


ALBUM_KEY_VERSION = 2


def migrate_album_keys(account_id, legacy_keys, library=None):
    """Rewrite album selections stored by display name to album keys (#81).

    `legacy_keys` maps a display name to the key it used to resolve to, or
    is None if the album list could not be fetched. Runs once per library:
    afterwards a plain name is a valid key of its own (e.g. the older of
    two same-named albums) and must not be rewritten again.
    Returns {old_name: new_key} for every rewritten entry.
    """
    if legacy_keys is None:
        return {}
    with _locked(_sync_config_path(account_id) + ".lock"):
        config = get_sync_config(account_id)
        section = config.setdefault(
            "shared_library" if library == "shared" else "albums", {})
        if section.get("key_version", 1) >= ALBUM_KEY_VERSION:
            return {}
        selected = section.setdefault("selected", {})
        moved = {}
        for name in list(selected):
            key = legacy_keys.get(name)
            if not key or key == name:
                continue
            enabled = selected.pop(name)
            selected.setdefault(key, enabled)
            moved[name] = key
        section["key_version"] = ALBUM_KEY_VERSION
        save_sync_config(account_id, config)
    return moved


