#!/usr/bin/env python3
"""Sign in to Somtoday from the terminal and print the ``somtoday://`` redirect.

Optional companion to the Home Assistant config flow for when the browser
route does not work. Paste the login link from the Home Assistant form, answer
the prompts (school, username, password) and the script prints the
``somtoday://…?code=…`` address to paste back into Home Assistant.

    python3 tools/somtoday_login.py "https://inloggen.somtoday.nl/oauth2/authorize?…"

Only the Python standard library is used. The password is read with
``getpass`` (or from ``SOMTODAY_PASSWORD``), is sent only to
inloggen.somtoday.nl and is never written anywhere. The code it prints is
bound to the PKCE challenge in the Home Assistant link, so it is useless to
anyone without the matching verifier inside Home Assistant.

Limits, by design: this walks Somtoday's own login form, so it only works for
schools that use a Somtoday username and password. Schools that send you to
Microsoft, Google or a school portal (SSO) are detected and refused — use the
browser route for those. Somtoday can change its login page at any time; when
the script no longer recognises a step it stops with a clear message rather
than guessing.
"""
from __future__ import annotations

import argparse
import getpass
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.cookiejar import CookieJar

LOGIN_HOST = "inloggen.somtoday.nl"
REDIRECT_SCHEME = "somtoday:"
MAX_STEPS = 10
TIMEOUT = 30
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

# Field-name suffixes on Somtoday's Wicket forms. Wicket numbers some names per
# render (``organisatieSearchField--selected-value-2``), so match loosely.
_SCHOOL_TEXT = "organisatieSearchField"
_SCHOOL_ID_RE = re.compile(r"organisatieSearchField--selected-value-\d+$")
_USERNAME = "usernameField"
_PASSWORD = "passwordField"


class LoginError(Exception):
    """The login cannot continue; the message says why, in Dutch."""


class RedirectCaptured(Exception):
    """Raised by the opener when Somtoday redirects to ``somtoday://``."""

    def __init__(self, url: str) -> None:
        """Keep the captured redirect."""
        super().__init__(url)
        self.url = url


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
                        "placeholder": a.get("placeholder", ""),
                    }
                )
        elif tag == "script":
            self._in_script = True
        if "form--note-error" in a.get("class", ""):
            self._error_depth = 1
        elif self._error_depth and tag not in ("br", "input", "img"):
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
    ``loginLink=x`` to the form before submitting; without it the POST just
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
    return urllib.parse.urljoin(page.url, html.unescape(match.group(1)))


@dataclass
class Answers:
    """What the user tells the script; asked lazily, at most once each."""

    school: str | None = None
    username: str | None = None
    password: str | None = None
    ask: object = input
    ask_secret: object = getpass.getpass

    def get_school(self) -> str:
        """Return the school search term, asking once."""
        if not self.school:
            self.school = self.ask("Schoolnaam (deel is genoeg): ").strip()
        return self.school

    def get_username(self) -> str:
        """Return the username, asking once."""
        if not self.username:
            self.username = self.ask("Gebruikersnaam: ").strip()
        return self.username

    def get_password(self) -> str:
        """Return the password, asking once without echo."""
        if not self.password:
            self.password = os.environ.get("SOMTODAY_PASSWORD") or self.ask_secret(
                "Wachtwoord: "
            )
        return self.password


class _CaptureRedirects(urllib.request.HTTPRedirectHandler):
    """Follow normal redirects, but stop at ``somtoday://`` and report it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        location = headers.get("Location", "")
        if location.lower().startswith(REDIRECT_SCHEME):
            raise RedirectCaptured(location)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class SomtodayLogin:
    """Walk Somtoday's login pages until it redirects to ``somtoday://``."""

    def __init__(self, answers: Answers, opener=None, out=sys.stderr) -> None:
        """Set up a cookie-keeping opener (or use the one given, for tests)."""
        self.answers = answers
        self.out = out
        self.opener = opener or urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()), _CaptureRedirects()
        )

    def _open(self, url: str, data: dict[str, str] | None = None) -> Page:
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "nl-NL,nl;q=0.9",
            },
        )
        try:
            with self.opener.open(req, timeout=TIMEOUT) as resp:
                final = resp.geturl()
                text = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            raise LoginError(
                f"Somtoday antwoordde met HTTP {err.code} op {_safe(url)}."
            ) from err
        except urllib.error.URLError as err:
            raise LoginError(f"Kon Somtoday niet bereiken: {err.reason}") from err
        if urllib.parse.urlparse(final).hostname != LOGIN_HOST:
            raise LoginError(
                "Je school stuurt je door naar een andere inlogpagina ("
                f"{urllib.parse.urlparse(final).hostname}), bijvoorbeeld Microsoft "
                "of Google. Dat kan dit script niet; gebruik de browser-route."
            )
        return parse_page(final, text)

    def _pick_school(self, page: Page) -> tuple[str, str]:
        source = school_search_url(page)
        if not source:
            raise LoginError("De schoolkiezer van Somtoday is niet herkend.")
        term = self.answers.get_school()
        sep = "&" if "?" in source else "?"
        req = urllib.request.Request(
            f"{source}{sep}{urllib.parse.urlencode({'term': term})}",
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        with self.opener.open(req, timeout=TIMEOUT) as resp:
            matches = json.loads(resp.read().decode("utf-8"))
        if not matches:
            raise LoginError(f"Geen school gevonden voor '{term}'.")
        if len(matches) == 1:
            choice = matches[0]
        else:
            exact = [m for m in matches if m["value"].lower() == term.lower()]
            if len(exact) == 1:
                choice = exact[0]
            else:
                for i, m in enumerate(matches, 1):
                    print(f"  {i:2}. {m['label']}", file=self.out)
                raw = self.answers.ask("Kies het nummer van je school: ").strip()
                try:
                    choice = matches[int(raw) - 1]
                except (ValueError, IndexError) as err:
                    raise LoginError("Ongeldige keuze.") from err
        print(f"School: {choice['label']}", file=self.out)
        return choice["id"], choice["value"]

    def _fill(self, page: Page, form: Form) -> dict[str, str]:
        data: dict[str, str] = {}
        visible = [i for i in form.inputs if i["type"] not in ("hidden", "checkbox", "submit")]
        names = {i["name"] for i in form.inputs}
        school: tuple[str, str] | None = None
        if any(_SCHOOL_ID_RE.search(n) for n in names):
            school = self._pick_school(page)
        for item in form.inputs:
            name, kind = item["name"], item["type"]
            if kind == "checkbox":
                continue  # "onthoud mij" and the like: leave unticked
            if _SCHOOL_ID_RE.search(name):
                data[name] = school[0]
            elif name.endswith(_SCHOOL_TEXT):
                data[name] = school[1]
            elif name.endswith(_USERNAME):
                data[name] = self.answers.get_username()
            elif name.endswith(_PASSWORD) or kind == "password":
                data[name] = self.answers.get_password()
            elif kind == "hidden" or item["value"]:
                data[name] = item["value"]
            elif name == "organisatie" and len(visible) > 1:
                data[name] = ""  # read-only school label on the username step
            else:
                # Something new, e.g. a two-factor code: ask rather than guess.
                label = item["placeholder"] or name.split(":")[-1]
                data[name] = self.answers.ask(f"Somtoday vraagt om '{label}': ").strip()
        marker = submit_marker(page, form.id)
        if marker:
            data[marker] = "x"
        return data

    def run(self, authorize_url: str) -> str:
        """Do the login and return the ``somtoday://`` redirect URL."""
        parsed = urllib.parse.urlparse(authorize_url.strip())
        if parsed.scheme != "https" or parsed.hostname != LOGIN_HOST:
            raise LoginError(
                "Dat is geen Somtoday-inloglink. Kopieer de link uit het "
                "Home Assistant-formulier (begint met https://inloggen.somtoday.nl/)."
            )
        try:
            page = self._open(authorize_url.strip())
            seen: set[tuple[str, frozenset[str]]] = set()
            for _ in range(MAX_STEPS):
                if page.errors:
                    raise LoginError("Somtoday meldt: " + " ".join(page.errors))
                form = next((f for f in page.forms if f.id), None)
                if form is None:
                    raise LoginError(
                        "Geen inlogformulier gevonden en geen code ontvangen. "
                        "Mogelijk is de inlogpagina van Somtoday veranderd."
                    )
                key = (form.id, frozenset(i["name"] for i in form.inputs))
                if key in seen:
                    raise LoginError(
                        f"Somtoday blijft dezelfde stap tonen ({form.id}). "
                        "Controleer school, gebruikersnaam en wachtwoord."
                    )
                seen.add(key)
                data = self._fill(page, form)
                page = self._open(urllib.parse.urljoin(page.url, form.action), data)
            raise LoginError("Te veel stappen zonder code; afgebroken.")
        except RedirectCaptured as captured:
            if "code=" not in captured.url:
                raise LoginError(
                    "Somtoday stuurde terug zonder code: " + _safe(captured.url)
                ) from None
            return captured.url


def _safe(url: str) -> str:
    """Drop query values (the ``auth`` JWT, codes) from a URL for messages."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(parts._replace(query="…" if parts.query else ""))


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("url", nargs="?", help="de inloglink uit Home Assistant")
    ap.add_argument("--school", help="schoolnaam (of een deel ervan)")
    ap.add_argument("--username", help="Somtoday-gebruikersnaam")
    args = ap.parse_args(argv)

    url = args.url or input("Plak de inloglink uit Home Assistant: ")
    login = SomtodayLogin(Answers(school=args.school, username=args.username))
    try:
        redirect = login.run(url)
    except LoginError as err:
        print(f"Mislukt: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    print("\nGelukt. Plak deze regel nu in Home Assistant (de code verloopt binnen "
          "een paar minuten):\n", file=sys.stderr)
    print(redirect)
    return 0


if __name__ == "__main__":
    sys.exit(main())
