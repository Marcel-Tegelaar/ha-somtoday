"""Tests for the username/password login on Somtoday's own pages."""
from __future__ import annotations

import re

import aiohttp
import pytest
from aioresponses import aioresponses

from custom_components.somtoday import login_form
from custom_components.somtoday.login_form import (
    FormLoginError,
    School,
    SomtodayFormLogin,
)

BASE = "https://inloggen.somtoday.nl"
AUTHORIZE = re.compile(r"^https://inloggen\.somtoday\.nl/oauth2/authorize\?.*$")
SEARCH = re.compile(r"^https://inloggen\.somtoday\.nl/\?0--panel-organisatieSelectionForm.*term=.*$")
SCHOOL_POST = f"{BASE}/?0-1.-panel-organisatieSelectionForm&auth=JWT"
USER_POST = f"{BASE}/?2-1.-panel-signInForm&auth=JWT"
PASSWORD_POST = f"{BASE}/?3-1.-passwordForm&auth=JWT"
SCHOOL = School(id="uuid-2", name="Maerlant Lyceum", label="Maerlant Lyceum - DEN HAAG")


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
<input type="hidden" name="organisatieSearchField--selected-value-1" value="">
<input type="text" name="organisatieSearchFieldPanel:organisatieSearchFieldPanel_body:organisatieSearchField">
<input type="checkbox" name="rememberOrganisatie">
</form>
<script>/*<![CDATA[*/
$('#organisatieSearchField').quickSearch({{max: 30, source: './?0--panel-organisatieSelectionForm-organisatieSearchFieldPanel-organisatieSearchFieldPanel_body-organisatieSearchField'}});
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
<input type="password" name="passwordFieldPanel:passwordFieldPanel_body:passwordField">
</form>
<script>{_submit_js("passwordForm", "loginLink")}</script></body></html>"""

ERROR_PAGE = PASSWORD_PAGE.replace(
    "<form",
    '<div class="form--note-error"><ul><li><span>Ongeldige gebruikersnaam of wachtwoord</span></li></ul></div><form',
    1,
)

MFA_PAGE = """<html><body>
<form id="totpForm" method="post" action="./?4-1.-totpForm&amp;auth=JWT">
<input type="text" name="totpFieldPanel:totpFieldPanel_body:totpField">
</form></body></html>"""


def _login_page(mock: aioresponses) -> None:
    """Authorize redirects to the Wicket school page, as Somtoday does."""
    mock.get(AUTHORIZE, status=302, headers={"Location": f"{BASE}/?0&auth=JWT"})
    mock.get(f"{BASE}/?0&auth=JWT", body=SCHOOL_PAGE, content_type="text/html")


async def _code(mock_setup, password="geheim"):
    with aioresponses() as mock:
        mock_setup(mock)
        async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar()) as session:
            login = SomtodayFormLogin(session)
            result = await login.async_get_code(SCHOOL, "123456", password)
        return result, mock


def _happy(mock: aioresponses, password_page=PASSWORD_PAGE, final=None) -> None:
    _login_page(mock)
    mock.post(SCHOOL_POST, status=302, headers={"Location": "./?2&auth=JWT"})
    mock.get(f"{BASE}/?2&auth=JWT", body=USER_PAGE, content_type="text/html")
    mock.post(USER_POST, status=302, headers={"Location": "./?3&auth=JWT"})
    mock.get(f"{BASE}/?3&auth=JWT", body=password_page, content_type="text/html")
    if final:
        final(mock)


def _posted(mock: aioresponses, url: str) -> dict:
    form = url.split("-panel-")[-1].split("?")[-1].split("&")[0].split(".-")[-1]
    for (method, req_url), calls in mock.requests.items():
        if method == "POST" and form in str(req_url):
            return dict(calls[0].kwargs["data"])
    raise AssertionError(f"no POST to {url}: {list(mock.requests)}")


async def test_full_login_returns_code_bound_to_its_state(monkeypatch):
    states = iter(["state-1"])
    monkeypatch.setattr(login_form, "generate_state", lambda: next(states))

    def final(mock):
        mock.post(
            PASSWORD_POST,
            status=302,
            headers={
                "Location": "somtoday://nl.topicus.somtoday.leerling/oauth/callback"
                "?code=the-code&state=state-1"
            },
        )

    (code, verifier), mock = await _code(lambda m: _happy(m, final=final))

    assert code == "the-code"
    assert len(verifier) == 128
    school = _posted(mock, SCHOOL_POST)
    assert school["organisatieSearchField--selected-value-1"] == "uuid-2"
    assert school[
        "organisatieSearchFieldPanel:organisatieSearchFieldPanel_body:organisatieSearchField"
    ] == "Maerlant Lyceum"
    assert school["nextLink"] == "x"
    assert "rememberOrganisatie" not in school
    user = _posted(mock, USER_POST)
    assert user["usernameFieldPanel:usernameFieldPanel_body:usernameField"] == "123456"
    assert user["organisatie"] == ""
    assert user["loginLink"] == "x"
    password = _posted(mock, PASSWORD_POST)
    assert password["passwordFieldPanel:passwordFieldPanel_body:passwordField"] == "geheim"


async def test_wrong_password_reports_somtoday_message():
    def final(mock):
        mock.post(PASSWORD_POST, body=ERROR_PAGE, content_type="text/html")

    with pytest.raises(FormLoginError) as err:
        await _code(lambda m: _happy(m, final=final))
    assert err.value.reason == "invalid_credentials"
    assert "Ongeldige gebruikersnaam" in err.value.detail
    assert "geheim" not in str(err.value)


async def test_same_step_twice_is_a_credential_failure():
    def final(mock):
        mock.post(PASSWORD_POST, body=PASSWORD_PAGE, content_type="text/html")

    with pytest.raises(FormLoginError) as err:
        await _code(lambda m: _happy(m, final=final))
    assert err.value.reason == "invalid_credentials"


async def test_two_factor_step_is_refused():
    def final(mock):
        mock.post(PASSWORD_POST, body=MFA_PAGE, content_type="text/html")

    with pytest.raises(FormLoginError) as err:
        await _code(lambda m: _happy(m, final=final))
    assert err.value.reason == "unsupported_step"
    assert err.value.detail == "totpField"


async def test_sso_school_is_detected():
    def setup(mock):
        _login_page(mock)
        mock.post(
            SCHOOL_POST,
            status=302,
            headers={"Location": "https://login.microsoftonline.com/x"},
        )
        mock.get("https://login.microsoftonline.com/x", body="<html></html>")

    with pytest.raises(FormLoginError) as err:
        await _code(setup)
    assert err.value.reason == "sso_school"
    assert err.value.detail == "login.microsoftonline.com"


async def test_redirect_with_foreign_state_is_rejected():
    def final(mock):
        mock.post(
            PASSWORD_POST,
            status=302,
            headers={"Location": "somtoday://x/oauth/callback?code=c&state=other"},
        )

    with pytest.raises(FormLoginError) as err:
        await _code(lambda m: _happy(m, final=final))
    assert err.value.reason == "login_changed"


async def test_server_error_is_cannot_connect():
    def setup(mock):
        mock.get(AUTHORIZE, status=503)

    with pytest.raises(FormLoginError) as err:
        await _code(setup)
    assert err.value.reason == "cannot_connect"


async def test_search_schools():
    with aioresponses() as mock:
        _login_page(mock)
        mock.get(
            SEARCH,
            payload=[
                {"id": "uuid-1", "label": "Lyceum Ypenburg - DEN HAAG", "value": "Lyceum Ypenburg"},
                {"label": "broken"},
            ],
        )
        schools = await login_form.async_search_schools("Ypenburg")
    assert schools == [
        School(id="uuid-1", name="Lyceum Ypenburg", label="Lyceum Ypenburg - DEN HAAG")
    ]


async def test_search_without_picker_is_login_changed():
    with aioresponses() as mock:
        mock.get(AUTHORIZE, body="<html><form id='x'></form></html>", content_type="text/html")
        with pytest.raises(FormLoginError) as err:
            await login_form.async_search_schools("x")
    assert err.value.reason == "login_changed"


async def test_network_error_is_cannot_connect():
    with aioresponses() as mock:
        mock.get(AUTHORIZE, exception=aiohttp.ClientConnectionError("down"))
        with pytest.raises(FormLoginError) as err:
            await login_form.async_search_schools("x")
    assert err.value.reason == "cannot_connect"


async def test_password_login_exchanges_the_code(monkeypatch, tokens):
    async def fake_get_code(self, school, username, password):
        return "the-code", "the-verifier"

    calls = []

    async def fake_exchange(session, code, verifier):
        calls.append((code, verifier))
        return tokens

    monkeypatch.setattr(SomtodayFormLogin, "async_get_code", fake_get_code)
    monkeypatch.setattr(login_form, "async_exchange_code", fake_exchange)
    result = await login_form.async_password_login(object(), SCHOOL, "u", "p")
    assert result is tokens
    assert calls == [("the-code", "the-verifier")]


async def test_form_posts_carry_origin_and_fetch_metadata(monkeypatch):
    def final(mock):
        mock.post(
            PASSWORD_POST,
            status=302,
            headers={"Location": "somtoday://x/oauth/callback?code=c"},
        )

    _result, mock = await _code(lambda m: _happy(m, final=final))
    for (method, _url), calls in mock.requests.items():
        if method == "POST":
            headers = calls[0].kwargs["headers"]
            assert headers["Origin"] == "https://inloggen.somtoday.nl"
            assert headers["Referer"].startswith("https://inloggen.somtoday.nl/?")
            assert headers["Sec-Fetch-Site"] == "same-origin"
