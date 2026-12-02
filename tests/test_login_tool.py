"""Offline tests for tools/somtoday_login.py, using Somtoday-shaped pages."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import urllib.parse

import pytest

_PATH = pathlib.Path(__file__).parent.parent / "tools" / "somtoday_login.py"
_spec = importlib.util.spec_from_file_location("somtoday_login", _PATH)
tool = importlib.util.module_from_spec(_spec)
sys.modules["somtoday_login"] = tool
_spec.loader.exec_module(tool)

BASE = "https://inloggen.somtoday.nl"
AUTH_URL = f"{BASE}/oauth2/authorize?client_id=somtoday-leerling-native&state=s1"
REDIRECT = "somtoday://nl.topicus.somtoday.leerling/oauth/callback?code=abc123&state=s1"


def _submit_js(form_id: str, marker: str) -> str:
    return (
        "Wicket.Event.add('id3', 'click', function(event) { var f = "
        f"document.getElementById('{form_id}');document.getElementById('{form_id}_hf_0')"
        f".innerHTML += '<input type=\"hidden\" name=\"{marker}\" value=\"x\" />';"
        "Wicket.Event.requestSubmit(f);return false;;});"
    )


SCHOOL_PAGE = f"""<html><body>
<form id="organisatieSelectionForm" method="post"
 action="./?0-1.-panel-organisatieSelectionForm&amp;auth=JWT">
<div id="organisatieSelectionForm_hf_0"></div>
<input type="hidden" name="organisatieSearchField--selected-value-1" value="">
<input type="text" name="organisatieSearchFieldPanel:organisatieSearchFieldPanel_body:organisatieSearchField" placeholder="Schoolnaam">
<input type="checkbox" name="rememberOrganisatie">
</form>
<script>/*<![CDATA[*/
$('#organisatieSearchField').quickSearch({{max: 30, hiddenField: 'organisatieSearchField--selected-value-1', source: './?0--panel-organisatieSelectionForm-organisatieSearchFieldPanel-organisatieSearchFieldPanel_body-organisatieSearchField'}});
{_submit_js("organisatieSelectionForm", "nextLink")}
/*]]>*/</script></body></html>"""

USER_PAGE = f"""<html><body>
<form id="signInForm" method="post" action="./?2-1.-panel-signInForm&amp;auth=JWT">
<input type="text" name="organisatie" value="">
<input type="text" name="usernameFieldPanel:usernameFieldPanel_body:usernameField">
<input type="checkbox" name="rememberUsername">
</form>
<script>{_submit_js("signInForm", "loginLink")}</script></body></html>"""

PASSWORD_PAGE = f"""<html><body>
<form id="passwordForm" method="post" action="./?3-1.-passwordForm&amp;auth=JWT">
<input type="hidden" name="loginLink" value="">
<input type="password" name="passwordFieldPanel:passwordFieldPanel_body:passwordField">
</form>
<script>{_submit_js("passwordForm", "loginLink")}</script></body></html>"""

ERROR_PAGE = PASSWORD_PAGE.replace(
    "<form", '<div class="form--note-error"><ul><li><span>Ongeldig wachtwoord</span></li></ul></div><form', 1
)

SCHOOLS = [
    {"id": "uuid-1", "label": "Lyceum Ypenburg - DEN HAAG", "value": "Lyceum Ypenburg"},
    {"id": "uuid-2", "label": "Maerlant Lyceum - 'S-GRAVENHAGE", "value": "Maerlant Lyceum"},
]


class _Resp:
    def __init__(self, url: str, body: str) -> None:
        self._url, self._body = url, body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self) -> str:
        return self._url

    def read(self) -> bytes:
        return self._body.encode()


class FakeSomtoday:
    """Plays Somtoday's three login steps; records every POST."""

    def __init__(self, password_ok: bool = True, final_host: str = "inloggen.somtoday.nl"):
        self.posts: list[tuple[str, dict[str, str]]] = []
        self.password_ok = password_ok
        self.final_host = final_host

    def open(self, req, timeout=None):
        url = req.full_url
        if "term=" in url:
            return _Resp(url, json.dumps(SCHOOLS))
        if req.data is None:
            if self.final_host != "inloggen.somtoday.nl":
                return _Resp(f"https://{self.final_host}/login", "<html></html>")
            return _Resp(f"{BASE}/?0&auth=JWT", SCHOOL_PAGE)
        data = dict(urllib.parse.parse_qsl(req.data.decode(), keep_blank_values=True))
        self.posts.append((url, data))
        if "organisatieSelectionForm" in url:
            return _Resp(f"{BASE}/?2&auth=JWT", USER_PAGE)
        if "signInForm" in url:
            return _Resp(f"{BASE}/?3&auth=JWT", PASSWORD_PAGE)
        if "passwordForm" in url:
            if not self.password_ok:
                return _Resp(f"{BASE}/?3&auth=JWT", ERROR_PAGE)
            raise tool.RedirectCaptured(REDIRECT)
        raise AssertionError(url)


def _answers(**kw):
    replies = iter(kw.pop("replies", []))
    return tool.Answers(
        ask=lambda prompt: next(replies), ask_secret=lambda prompt: "geheim", **kw
    )


def test_full_login_returns_redirect():
    fake = FakeSomtoday()
    login = tool.SomtodayLogin(
        _answers(school="Maerlant Lyceum", username="123456"), opener=fake
    )
    assert login.run(AUTH_URL) == REDIRECT

    (u1, school), (u2, user), (u3, pw) = fake.posts
    assert u1 == f"{BASE}/?0-1.-panel-organisatieSelectionForm&auth=JWT"
    assert school["organisatieSearchField--selected-value-1"] == "uuid-2"
    assert school["nextLink"] == "x"
    assert "rememberOrganisatie" not in school
    assert user["usernameFieldPanel:usernameFieldPanel_body:usernameField"] == "123456"
    assert user["loginLink"] == "x"
    assert pw["passwordFieldPanel:passwordFieldPanel_body:passwordField"] == "geheim"
    assert pw["loginLink"] == "x"


def test_ambiguous_school_asks_for_number():
    fake = FakeSomtoday()
    login = tool.SomtodayLogin(_answers(replies=["lyceum", "1", "u"]), opener=fake)
    assert login.run(AUTH_URL) == REDIRECT
    assert fake.posts[0][1]["organisatieSearchField--selected-value-1"] == "uuid-1"


def test_wrong_password_reports_somtoday_message():
    login = tool.SomtodayLogin(
        _answers(school="Maerlant Lyceum", username="u"),
        opener=FakeSomtoday(password_ok=False),
    )
    with pytest.raises(tool.LoginError, match="Ongeldig wachtwoord"):
        login.run(AUTH_URL)


def test_sso_school_is_refused():
    login = tool.SomtodayLogin(
        _answers(), opener=FakeSomtoday(final_host="login.microsoftonline.com")
    )
    with pytest.raises(tool.LoginError, match="microsoftonline"):
        login.run(AUTH_URL)


def test_rejects_non_somtoday_url():
    with pytest.raises(tool.LoginError, match="geen Somtoday-inloglink"):
        tool.SomtodayLogin(_answers(), opener=FakeSomtoday()).run(
            "https://example.com/oauth2/authorize"
        )


def test_submit_marker_and_search_url():
    page = tool.parse_page(f"{BASE}/?0&auth=JWT", SCHOOL_PAGE)
    assert tool.submit_marker(page, "organisatieSelectionForm") == "nextLink"
    assert tool.school_search_url(page).startswith(f"{BASE}/?0--panel-organisatieSelectionForm")
