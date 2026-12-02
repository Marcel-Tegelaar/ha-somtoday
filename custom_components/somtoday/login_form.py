"""Sign in with a Somtoday username and password by walking the login form.

Somtoday disabled the OAuth password grant, so the only way to sign in with a
password from Home Assistant is to do what a browser does: open the authorize
URL, pick the school, submit the username and then the password on Somtoday's
own (Apache Wicket) login pages, and catch the ``somtoday://`` redirect that
carries the authorization code. The code is then exchanged with PKCE exactly
like the browser route.

This is deliberately an *extra* route next to the browser flow, not a
replacement: it only works for schools that use a Somtoday username and
password. A school that sends the user to Microsoft, Google or a school portal
is detected and reported, and anything on the login pages that this module
does not recognise stops the login with a clear error instead of guessing.

The password is used for this one login only. It is never stored, logged or
put on the event bus; only the resulting refresh token is kept.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import aiohttp
from yarl import URL

from .auth import (
    SomtodayTokens,
    async_exchange_code,
    build_authorize_url,
    code_challenge_from_verifier,
    extract_code,
    generate_code_verifier,
    generate_state,
)

LOGIN_HOST = "inloggen.somtoday.nl"
REDIRECT_SCHEME = "somtoday:"
MAX_STEPS = 8
MAX_REDIRECTS = 10
TIMEOUT = aiohttp.ClientTimeout(total=30)
# An honest client name. Somtoday sits behind Cloudflare, which refuses a
# browser User-Agent coming from a non-browser HTTP stack (HTTP 403).
USER_AGENT = "HomeAssistant-Somtoday (+https://github.com/Marcel-Tegelaar/ha-somtoday)"

# Field names on Somtoday's Wicket forms. Wicket numbers some of them per
# render (``organisatieSearchField--selected-value-2``), so match loosely.
_SCHOOL_TEXT = "organisatieSearchField"
_SCHOOL_ID_RE = re.compile(r"organisatieSearchField--selected-value-\d+$")
_USERNAME = "usernameField"
_PASSWORD = "passwordField"
# Read-only label of the chosen school on the username step.
_PASSTHROUGH = frozenset({"organisatie"})


class FormLoginError(Exception):
    """The form login failed. ``reason`` is a config-flow error key.

    ``detail`` carries text that is safe to show the user: Somtoday's own
    error message, or the host a school redirects to. Never a password, code
    or token.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        """Keep the error key and the user-facing detail."""
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass
class School:
    """One match from Somtoday's school picker."""

    id: str
    name: str
    label: str


@dataclass
class Form:
    """One ``<form>`` on a login page."""

    id: str
    action: str
    inputs: list[dict[str, str]] = field(default_factory=list)


@dataclass
class Page:
    """What a login page offers: its forms, script text and error notes."""

    url: str
    forms: list[Form] = field(default_factory=list)
    scripts: str = ""
    errors: list[str] = field(default_factory=list)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[Form] = []
        self.scripts: list[str] = []
        self.errors: list[str] = []
        self._form: Form | None = None
        self._in_script = False
        self._error_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            self._form = Form(id=a.get("id", ""), action=a.get("action", ""))
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None:
            if a.get("name"):
                self._form.inputs.append(
                    {
                        "name": a["name"],
                        "type": a.get("type", "text").lower(),
                        "value": a.get("value", ""),
                    }
                )
        elif tag == "script":
            self._in_script = True
        if "form--note-error" in a.get("class", ""):
            self._error_depth = 1
        elif self._error_depth and tag not in ("br", "input", "img", "meta"):
            self._error_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False
        if self._error_depth:
            self._error_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append(data)
        elif self._error_depth and data.strip():
            self.errors.append(data.strip())


def parse_page(url: str, body: str) -> Page:
    """Parse a Somtoday login page into its forms, scripts and error notes."""
    parser = _PageParser()
    parser.feed(body)
    return Page(
        url=url,
        forms=parser.forms,
        scripts="\n".join(parser.scripts),
        errors=parser.errors,
    )


def submit_marker(page: Page, form_id: str) -> str | None:
    """Return the hidden ``name=x`` that the form's submit link injects.

    Wicket's "Volgende"/"Inloggen" links add e.g. ``nextLink=x`` or
    ``loginLink=x`` to the form before submitting; without it the POST only
    re-renders the same step.
    """
    pattern = re.compile(
        r"getElementById\('" + re.escape(form_id) + r"_hf_0'\)\.innerHTML\s*\+=\s*"
        r"'<input type=\\?\"hidden\\?\" name=\\?\"([\w:-]+)\\?\" value=\\?\"x"
    )
    match = pattern.search(page.scripts)
    return match.group(1) if match else None


def school_search_url(page: Page) -> str | None:
    """Return the autocomplete URL of the school picker, if the page has one."""
    match = re.search(r"source:\s*'([^']*organisatieSearchField[^']*)'", page.scripts)
    if not match:
        return None
    return urljoin(page.url, html.unescape(match.group(1)))


def form_data(
    page: Page, form: Form, school: School | None, username: str, password: str
) -> dict[str, str]:
    """Fill one login step. Raises ``FormLoginError`` on anything unknown."""
    data: dict[str, str] = {}
    for item in form.inputs:
        name, kind = item["name"], item["type"]
        if kind in ("checkbox", "radio", "submit", "button"):
            continue  # "onthoud mij" and the like stay unticked
        if _SCHOOL_ID_RE.search(name) or name.endswith(_SCHOOL_TEXT):
            if school is None:
                raise FormLoginError("login_changed", "school picker")
            data[name] = school.id if _SCHOOL_ID_RE.search(name) else school.name
        elif name.endswith(_USERNAME):
            data[name] = username
        elif name.endswith(_PASSWORD) or kind == "password":
            data[name] = password
        elif kind == "hidden" or item["value"] or name in _PASSTHROUGH:
            data[name] = item["value"]
        else:
            # A field we do not know, e.g. a two-factor code: cannot be
            # answered from Home Assistant, so stop rather than guess.
            raise FormLoginError("unsupported_step", name.split(":")[-1])
    if marker := submit_marker(page, form.id):
        data[marker] = "x"
    return data


class SomtodayFormLogin:
    """One username/password login on Somtoday's own pages.

    Uses a private cookie jar: the Wicket session must not leak into Home
    Assistant's shared client session, and must not outlive this login.
    """

    def __init__(self, session: aiohttp.ClientSession) -> None:
        """Wrap a session that has its own, throw-away cookie jar."""
        self._session = session

    async def _request(
        self, url: str, data: dict[str, str] | None = None, referer: str | None = None
    ) -> Page:
        """GET or POST, follow http redirects, stop at ``somtoday://``."""
        method = "POST" if data is not None else "GET"
        for _ in range(MAX_REDIRECTS):
            headers = {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "nl-NL,nl;q=0.9",
            }
            if method == "POST":
                # Wicket's CSRF guard refuses a form POST without a matching
                # Origin (HTTP 403), as a browser would always send one.
                headers["Origin"] = f"https://{LOGIN_HOST}"
                if referer:
                    headers["Referer"] = referer
            # Wicket's resource-isolation policy reads Fetch Metadata first.
            headers["Sec-Fetch-Site"] = "same-origin" if referer else "none"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Dest"] = "document"
            async with self._session.request(
                method,
                # encoded=True: keep Wicket's ``?0-1.-panel-…`` query verbatim.
                URL(url, encoded=True),
                data=data,
                allow_redirects=False,
                headers=headers,
                timeout=TIMEOUT,
            ) as resp:
                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if location.lower().startswith(REDIRECT_SCHEME):
                        raise _Redirect(location)
                    url = urljoin(str(resp.url), location)
                    if resp.status in (301, 302, 303):
                        method, data = "GET", None
                    continue
                if resp.status >= 400:
                    raise FormLoginError(
                        "cannot_connect",
                        f"HTTP {resp.status} on {urlparse(str(resp.url)).path or '/'}",
                    )
                host = urlparse(str(resp.url)).hostname or ""
                if host != LOGIN_HOST:
                    raise FormLoginError("sso_school", host)
                return parse_page(str(resp.url), await resp.text())
        raise FormLoginError("login_changed", "too many redirects")

    async def async_search_schools(self, term: str) -> list[School]:
        """Look schools up in Somtoday's own school picker."""
        state = generate_state()
        page = await self._request(
            build_authorize_url(
                code_challenge_from_verifier(generate_code_verifier()), state
            )
        )
        source = school_search_url(page)
        if not source:
            raise FormLoginError("login_changed", "school picker")
        # Append the term by hand: passing ``params`` makes yarl rewrite the
        # Wicket query key ``?0--panel-…`` into ``?0--panel-…=``, which
        # Somtoday answers with 403.
        sep = "&" if "?" in source else "?"
        async with self._session.get(
            URL(f"{source}{sep}term={quote(term)}", encoded=True),
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "X-Requested-With": "XMLHttpRequest",
                "Referer": page.url,
            },
            timeout=TIMEOUT,
        ) as resp:
            if resp.status != 200:
                raise FormLoginError("cannot_connect", f"HTTP {resp.status} on school search")
            raw: Any = await resp.json(content_type=None)
        return [
            School(id=str(m["id"]), name=str(m["value"]), label=str(m["label"]))
            for m in raw
            if isinstance(m, dict) and m.get("id") and m.get("value")
        ]

    async def async_get_code(
        self, school: School, username: str, password: str
    ) -> tuple[str, str]:
        """Walk the login and return ``(code, code_verifier)``."""
        verifier = generate_code_verifier()
        state = generate_state()
        url = build_authorize_url(code_challenge_from_verifier(verifier), state)
        try:
            page = await self._request(url)
            seen: set[tuple[str, frozenset[str]]] = set()
            for _ in range(MAX_STEPS):
                if page.errors:
                    raise FormLoginError("invalid_credentials", " ".join(page.errors))
                form = next((f for f in page.forms if f.id), None)
                if form is None:
                    raise FormLoginError("login_changed", "no form")
                key = (form.id, frozenset(i["name"] for i in form.inputs))
                if key in seen:
                    raise FormLoginError("invalid_credentials", "")
                seen.add(key)
                data = form_data(page, form, school, username, password)
                page = await self._request(
                    urljoin(page.url, form.action), data, referer=page.url
                )
            raise FormLoginError("login_changed", "too many steps")
        except _Redirect as redirect:
            try:
                code = extract_code(redirect.location, state)
            except ValueError as err:
                raise FormLoginError("login_changed", str(err)) from None
            return code, verifier


class _Redirect(Exception):
    """Internal: Somtoday redirected to ``somtoday://``."""

    def __init__(self, location: str) -> None:
        super().__init__("redirect")
        self.location = location


def new_login_session() -> aiohttp.ClientSession:
    """Return a client session with its own cookie jar, for one login."""
    return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar())


async def async_search_schools(term: str) -> list[School]:
    """Search Somtoday's school picker in a throw-away session."""
    try:
        async with new_login_session() as session:
            return await SomtodayFormLogin(session).async_search_schools(term)
    except aiohttp.ClientError as err:
        raise FormLoginError("cannot_connect", type(err).__name__) from err


async def async_password_login(
    exchange_session: aiohttp.ClientSession,
    school: School,
    username: str,
    password: str,
) -> SomtodayTokens:
    """Sign in with username and password and return a fresh token set.

    The login itself runs in a throw-away session; the code exchange uses
    ``exchange_session`` (Home Assistant's shared one), like the browser route.
    """
    try:
        async with new_login_session() as session:
            code, verifier = await SomtodayFormLogin(session).async_get_code(
                school, username, password
            )
    except aiohttp.ClientError as err:
        raise FormLoginError("cannot_connect", type(err).__name__) from err
    return await async_exchange_code(exchange_session, code, verifier)
