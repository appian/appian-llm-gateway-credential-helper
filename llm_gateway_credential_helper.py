#!/usr/bin/env python3
"""Credential helper for the Appian LLM gateway, for Claude Code and Codex.

    llm_gateway_credential_helper.py login        sign in, in the browser
    llm_gateway_credential_helper.py print-token  print an access token to stdout (the default command)
    llm_gateway_credential_helper.py logout       sign out

See README.md for setup.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import http.server
import json
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from base64 import urlsafe_b64encode
from pathlib import Path

SCOPE = "aiplatformproxy offline_access"
CALLBACK_PATH = "/callback"
LOGIN_TIMEOUT_SECONDS = 300
LOCK_WAIT_SECONDS = 30  # how long `login` and `logout` wait for a sign-in or refresh already under way
REFRESH_SKEW_SECONDS = 60  # at most; never more than half the token's lifetime
HTTP_TIMEOUT_SECONDS = 30
FALLBACK_LIFETIME_SECONDS = 60  # when the server states no lifetime: the shortest a site allows
EXIT_OK, EXIT_ERROR, EXIT_NOT_SIGNED_IN = 0, 1, 2
SESSION_LOST = ("invalid_grant", "invalid_token", "invalid_client", "unauthorized_client", "access_denied")


class HelperError(Exception):
    """A failure whose message is safe to show: it never contains a token, code, or verifier."""


class NotSignedInError(HelperError):
    """There is no usable session; the user has to run ``login``."""


class TokenEndpointError(HelperError):
    def __init__(self, code: str, description: str, status: int, where: str):
        text = f"{code}: {description}" if description else code
        super().__init__(f"{text} (HTTP {status} from {where})")
        self.code = code


def err(message: str) -> None:
    print(message, file=sys.stderr)


CODE_CHARS = r"[^\w.\-]"  # an OAuth error code is a short token of plain characters


def _clean(text: object, limit: int = 200, bad: str = r"[^\x20-\x7e]") -> str:
    """Server text shown to the user: printable and short."""
    return re.sub(bad, "?", str(text or ""))[:limit]


# --------------------------------------------------------------------------- configuration and storage


class Config:
    def __init__(self, site: str, client_id: str):
        self.site = (site or "").strip().rstrip("/")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+", self.site):  # a host only: no path, port, or user info
            raise HelperError("Set the site URL with --site as https://<host>, for example "
                              "https://mysite.appiancloud.com, or run login with --site once.")
        self.client_id = (client_id or "").strip()
        if not self.client_id:
            raise HelperError("Set the client ID with --client-id, or run login with --client-id once.")
        base = self.site + "/suite"
        self.authorize_url = f"{base}/authorization/oauth/authorize"
        self.token_url = f"{base}/authorization/oauth/token"
        self.revoke_url = f"{base}/authorization/oauth/revoke"
        self.store_key = f"{self.site}|{self.client_id}"  # one session per site and client


def state_dir() -> Path:
    return Path.home() / ".appian-llm-gateway"


class KeyringTokenStore:
    """The OS keychain, through the ``keyring`` package.

    Windows Credential Manager holds at most 2560 bytes per secret (1280 characters, as keyring stores
    UTF-16), less than a JWT access token plus a refresh token. A record longer than ``CHUNK_CHARS`` is
    therefore split: its parts go in entries named ``<key>#<generation>#<n>``, and the main entry holds
    only ``{"chunks": n, "generation": ...}``. Parts of a new generation are written before the main
    entry points at them, so a reader never sees a mix of old and new parts.
    """

    description = "the OS keychain"
    SERVICE = "appian-llm-gateway"
    CHUNK_CHARS = 1000

    def __init__(self, keyring_module):
        self._keyring = keyring_module

    def _get(self, key: str) -> str | None:
        return self._keyring.get_password(self.SERVICE, key)

    def _manifest(self, key: str) -> dict | None:
        """The main entry, parsed."""
        try:
            return json.loads(self._get(key) or "")
        except ValueError:
            return None

    @staticmethod
    def _is_chunked(entry: dict | None) -> bool:
        return isinstance(entry, dict) and isinstance(entry.get("chunks"), int) and "generation" in entry

    def _part_keys(self, key: str, entry: dict) -> list[str]:
        return [f"{key}#{entry['generation']}#{n}" for n in range(entry["chunks"])]

    def _delete_parts(self, key: str, entry: dict | None) -> None:
        if self._is_chunked(entry):
            for part in self._part_keys(key, entry):
                with contextlib.suppress(Exception):
                    self._keyring.delete_password(self.SERVICE, part)

    def load(self, key: str) -> dict | None:
        entry = self._manifest(key)
        if not self._is_chunked(entry):
            return entry if isinstance(entry, dict) else None
        parts = [self._get(part) for part in self._part_keys(key, entry)]
        if any(part is None for part in parts):
            return None
        try:
            return json.loads("".join(parts))
        except ValueError:
            return None

    def save(self, key: str, record: dict) -> None:
        old = self._manifest(key)
        text = json.dumps(record)
        if len(text) <= self.CHUNK_CHARS:
            self._keyring.set_password(self.SERVICE, key, text)
        else:
            parts = [text[i:i + self.CHUNK_CHARS] for i in range(0, len(text), self.CHUNK_CHARS)]
            entry = {"chunks": len(parts), "generation": secrets.token_hex(4)}
            for part_key, part in zip(self._part_keys(key, entry), parts):
                self._keyring.set_password(self.SERVICE, part_key, part)
            self._keyring.set_password(self.SERVICE, key, json.dumps(entry))
        self._delete_parts(key, old)

    def delete(self, key: str) -> None:
        old = self._manifest(key)
        self._delete_parts(key, old)
        with contextlib.suppress(Exception):
            self._keyring.delete_password(self.SERVICE, key)



_OS_KEYCHAINS = {
    "keyring.backends.macOS",
    "keyring.backends.Windows",
    "keyring.backends.SecretService",
    "keyring.backends.libsecret",
    "keyring.backends.kwallet",
}


def open_store() -> KeyringTokenStore:
    """The OS keychain; there is no file fallback."""
    try:
        import keyring
    except ImportError:
        raise HelperError("The OS keychain is required but the 'keyring' package is not installed. "
                          "Install it with: python3 -m pip install keyring") from None
    try:
        backend = keyring.get_keyring()
    except Exception as problem:
        raise HelperError(f"The OS keychain could not be opened ({type(problem).__name__}).") from None
    if type(backend).__module__ not in _OS_KEYCHAINS:  # an allowlist: plugins and config can choose a plaintext file
        raise HelperError(f"Tokens must be stored in an OS keychain, but keyring is using {backend.name}. Check "
                          "PYTHON_KEYRING_BACKEND and keyringrc.cfg, and run this where an OS keychain is available.")
    return KeyringTokenStore(keyring)


@contextlib.contextmanager
def session_lock(key: str, timeout: float | None = None):
    """Let one process at a time refresh or open the browser; the others wait and then find the result."""
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    deadline = None if timeout is None else time.time() + timeout
    with open(directory / f"{hashlib.sha256(key.encode()).hexdigest()[:24]}.lock", "a+b") as handle:
        try:
            import fcntl
            lock = lambda: fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # noqa: E731
        except ImportError:  # Windows
            import msvcrt
            lock = lambda: (handle.seek(0), msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1))  # noqa: E731
        while True:
            try:
                lock()
                break
            except OSError:  # held by another process
                if deadline is not None and time.time() >= deadline:
                    raise HelperError("Another sign-in or refresh is still in progress. Try again shortly.") from None
                time.sleep(0.1)
        yield  # the lock is released when the file closes


# --------------------------------------------------------------------------- PKCE, HTTP and tokens


def new_code_verifier() -> str:
    return secrets.token_urlsafe(64)  # RFC 7636: 43 to 128 unreserved characters


def code_challenge_for(verifier: str) -> str:
    return urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def post_form(url: str, fields: dict) -> dict:
    request = urllib.request.Request(url, urllib.parse.urlencode(fields).encode(), method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
    where = urllib.parse.urlsplit(url)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as failure:
        try:
            body = json.loads(failure.read().decode("utf-8", "replace"))
            code, text = (_clean(body.get("error") or body.get("title") or "http_error", 60, CODE_CHARS),
                          _clean(body.get("error_description") or body.get("detail") or ""))
        except Exception:
            code, text = "http_error", ""
        raise TokenEndpointError(code, text, failure.code, where.path) from None  # the path only: no query
    except urllib.error.URLError as failure:
        raise HelperError(f"Could not reach {where.netloc}: {_clean(failure.reason)}") from None
    except ValueError:
        raise HelperError("The server's response was not valid JSON.") from None


def post_revoke(url: str, fields: dict, client_id: str) -> None:
    """RFC 7009 token revocation. Raises HelperError on any failure."""
    basic = base64.b64encode(f"{urllib.parse.quote(client_id, safe='')}:".encode()).decode("ascii")
    request = urllib.request.Request(url, urllib.parse.urlencode(fields).encode(), method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Authorization": f"Basic {basic}"})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS):
            return
    except urllib.error.HTTPError as failure:
        raise HelperError(f"HTTP {failure.code} from {urllib.parse.urlsplit(url).path}") from None
    except urllib.error.URLError as failure:
        raise HelperError(f"could not reach {urllib.parse.urlsplit(url).netloc}: {_clean(failure.reason)}") from None


def build_record(tokens: dict, previous: dict | None = None, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    if not tokens.get("access_token"):
        raise HelperError("The token response had no access token.")
    previous = previous or {}
    lifetime = int(tokens.get("expires_in") or FALLBACK_LIFETIME_SECONDS)
    return {
        "access_token": tokens["access_token"],
        "expires_at": now + lifetime,
        "lifetime": lifetime,
        # A refresh may or may not rotate the refresh token: keep the old one if no new one is issued.
        "refresh_token": tokens.get("refresh_token") or previous.get("refresh_token"),
        "scope": tokens.get("scope") or previous.get("scope"),
    }


def is_fresh(record: dict, now: float | None = None) -> bool:
    """True if the token has more than the refresh skew left.

    The skew is capped at half the token's lifetime so that a just-issued short-lived token
    still counts as fresh instead of being refreshed on every call.
    """
    now = time.time() if now is None else now
    skew = min(REFRESH_SKEW_SECONDS, record.get("lifetime", 2 * REFRESH_SKEW_SECONDS) / 2)
    return bool(record.get("access_token")) and record.get("expires_at", 0) - now > skew


# --------------------------------------------------------------------------- login


class _CallbackServer(http.server.HTTPServer):
    def __init__(self, address, state: str):
        super().__init__(address, _CallbackHandler)
        self.state = state
        self.params: dict | None = None
        self.timeout = 0.5  # how long handle_request waits for a connection before the deadline is checked again


_PAGE = ("<!doctype html><meta charset='utf-8'><title>{0}</title><body style='font-family:sans-serif;margin:3em'>"
         "<h2>{0}</h2><p>Return to your terminal or editor.</p>{1}</body>")
_DONE_PAGE = _PAGE.format("Signed in. You can close this tab.",
                          "<script>setTimeout(function(){window.close()},600)</script>").encode()
_FAILED_PAGE = _PAGE.format("Sign-in did not finish.", "").encode()


def _same_state(received: str, expected: str) -> bool:
    # Compared as bytes: compare_digest refuses str with non-ASCII characters.
    return hmac.compare_digest(received.encode("utf-8"), expected.encode("utf-8"))


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    # A connection that sends nothing (a browser's spare connection, say) is dropped after this many seconds,
    # so it cannot keep the login loop from reaching its deadline.
    timeout = 5

    def do_GET(self):  # noqa: N802 (http.server naming)
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != CALLBACK_PATH or self.server.params is not None:
            self.send_error(404)
            return
        # First value of each parameter; nothing from the query is echoed into the page.
        params: dict = {}
        for key, value in urllib.parse.parse_qsl(parsed.query):
            params.setdefault(key, value)
        if not _same_state(params.get("state", ""), self.server.state):
            self.send_error(400)  # not the response to this sign-in: ignore it and keep waiting
            return
        self.server.params = params
        body = _DONE_PAGE if "code" in params and "error" not in params else _FAILED_PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence request logging
        pass


def login(cfg: Config, store, open_browser=webbrowser.open, require_browser: bool = False) -> None:
    """Sign in through the browser and store the tokens.

    ``require_browser`` is for sign-ins started by an IDE: with no browser it gives up at once instead of
    printing an address and waiting for someone who is not there.
    """
    verifier = new_code_verifier()
    state = secrets.token_urlsafe(24)
    # Loopback redirect on a free port.
    server = _CallbackServer(("127.0.0.1", 0), state)
    try:
        redirect_uri = f"http://127.0.0.1:{server.server_address[1]}{CALLBACK_PATH}"
        url = cfg.authorize_url + "?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": cfg.client_id, "redirect_uri": redirect_uri, "scope": SCOPE,
            "state": state, "code_challenge_method": "S256",
            "code_challenge": code_challenge_for(verifier),
        })
        err(f"Opening your browser to sign in to {urllib.parse.urlsplit(cfg.site).netloc} ...")
        if not open_browser(url):
            if require_browser:
                raise NotSignedInError("Not signed in, and no browser could be opened here. "
                                       "Run `llm_gateway_credential_helper.py login` on a machine with a browser.")
            err("Could not open a browser. Open this address yourself:")
            err(url)
        deadline = time.time() + LOGIN_TIMEOUT_SECONDS
        while server.params is None:
            if time.time() > deadline:
                raise HelperError(f"Timed out after {LOGIN_TIMEOUT_SECONDS} seconds waiting for the sign-in to finish.")
            server.handle_request()
        params = server.params
    finally:
        server.server_close()

    if not _same_state(params.get("state", ""), state):  # the handler checks this already; kept as a backstop
        raise HelperError("The sign-in response did not match this request, so it was ignored.")
    if "error" in params:
        raise HelperError(f"Sign-in was refused: {_clean(params['error'], 60, CODE_CHARS)}"
                          + (f" ({_clean(params['error_description'])})" if params.get("error_description") else ""))
    if not params.get("code"):
        raise HelperError("The sign-in response had no authorization code.")

    tokens = post_form(cfg.token_url, {"grant_type": "authorization_code", "code": params["code"],
                                       "redirect_uri": redirect_uri, "client_id": cfg.client_id,
                                       "code_verifier": verifier})
    store.save(cfg.store_key, build_record(tokens))
    state_dir().mkdir(mode=0o700, parents=True, exist_ok=True)  # remember the (non-secret) site and client
    saved = state_dir() / "config.json"
    saved.write_text(json.dumps({"site": cfg.site, "client_id": cfg.client_id}), "utf-8")
    saved.chmod(0o600)
    err(f"Signed in. Tokens are stored in {store.description}.")


def get_access_token(cfg: Config, store, auto_login: bool = False, open_browser=webbrowser.open) -> str:
    """A valid access token: stored if fresh, else refreshed silently, else (with ``auto_login``) a browser sign-in."""
    record = store.load(cfg.store_key)
    if record and is_fresh(record):
        return record["access_token"]

    with session_lock(cfg.store_key, timeout=LOGIN_TIMEOUT_SECONDS + 30):
        record = store.load(cfg.store_key)  # another process may have finished while this one waited
        if record and is_fresh(record):
            return record["access_token"]

        if record and record.get("refresh_token"):
            try:
                tokens = post_form(cfg.token_url, {"grant_type": "refresh_token",
                                                   "refresh_token": record["refresh_token"],
                                                   "client_id": cfg.client_id})
            except TokenEndpointError as refused:
                if refused.code not in SESSION_LOST:  # a transient error never opens a browser
                    raise
            else:
                record = build_record(tokens, previous=record)
                store.save(cfg.store_key, record)
                return record["access_token"]

        if not auto_login:
            raise NotSignedInError("Not signed in, or the session expired. Run: llm_gateway_credential_helper.py login")
        login(cfg, store, open_browser=open_browser, require_browser=True)
        return store.load(cfg.store_key)["access_token"]


def logout(cfg: Config, store) -> bool:
    """Ask the server to revoke the refresh and access tokens, then delete them locally whatever happens.

    Returns True only if the server accepted every revocation request.
    """
    # Locked so a refresh finishing meanwhile cannot save new tokens after these are revoked and deleted.
    with session_lock(cfg.store_key, timeout=LOCK_WAIT_SECONDS):
        record = store.load(cfg.store_key)
        revoked = bool(record)
        if record:
            # Revoking the refresh token is what ends the session; the access token is revoked too where supported.
            for kind, token in (("refresh_token", record.get("refresh_token")),
                                ("access_token", record.get("access_token"))):
                if not token:
                    continue
                try:
                    post_revoke(cfg.revoke_url, {"token": token, "token_type_hint": kind}, cfg.client_id)
                except HelperError as problem:
                    revoked = False
                    err(f"Server-side revocation of the {kind.replace('_', ' ')} failed ({problem}).")
        store.delete(cfg.store_key)
    if not record:
        err("Not signed in; nothing to remove.")
    elif revoked:
        err("Signed out. The tokens were revoked on the server and deleted locally.")
    else:
        err("Signed out locally. The server did not confirm revocation, so the tokens may stay valid there until "
            "they expire.")
    return revoked


# --------------------------------------------------------------------------- command line


def load_saved() -> dict:
    """The site and client ID `login` last used, so the IDEs can run `print-token` with no arguments."""
    try:
        saved = json.loads((state_dir() / "config.json").read_text(encoding="utf-8"))
        return saved if isinstance(saved, dict) else {}
    except (OSError, ValueError):
        return {}


def build_parser(commands=("login", "print-token", "logout")) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sign in to an Appian site for the Appian LLM gateway.")
    parser.add_argument("command", nargs="?", default="print-token", choices=commands)
    parser.add_argument("--site", default="", help="site URL, e.g. https://mysite.appiancloud.com")
    parser.add_argument("--client-id", default="", help="client ID from your Appian administrator")
    parser.add_argument("--no-login", action="store_true",
                        help="never open a browser from print-token; exit 2 instead when not signed in")
    return parser


def config_from_args(args) -> Config:
    saved = load_saved()
    site = args.site or str(saved.get("site") or "")
    # A saved client ID belongs to the saved site, so it is not reused for a different --site.
    client_id = args.client_id or (str(saved.get("client_id") or "") if site == saved.get("site") else "")
    return Config(site, client_id)


def main(argv: list[str] | None = None, store=None, open_browser=webbrowser.open) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = config_from_args(args)
        store = store or open_store()
        if args.command == "login":
            # Locked here rather than in login(), which get_access_token calls while already holding the lock.
            with session_lock(cfg.store_key, timeout=LOCK_WAIT_SECONDS):
                login(cfg, store, open_browser=open_browser)
        elif args.command == "logout":
            logout(cfg, store)
        else:
            sys.stdout.write(get_access_token(cfg, store, auto_login=not args.no_login,
                                              open_browser=open_browser) + "\n")
            sys.stdout.flush()
        return EXIT_OK
    except NotSignedInError as problem:
        err(str(problem))
        return EXIT_NOT_SIGNED_IN
    except HelperError as problem:
        err(f"Error: {problem}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        err("Cancelled.")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
