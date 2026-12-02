"""Tests for the Somtoday config, reauth and options flows."""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.config_entries import SOURCE_REAUTH, SOURCE_RECONFIGURE, SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType

from custom_components.somtoday.api import SomtodayApiError
from custom_components.somtoday.auth import SomtodayAuthError, SomtodayInvalidAuth
from custom_components.somtoday.const import (
    CONF_API_URL,
    CONF_DAYS_AHEAD,
    CONF_PLANNER_ALLOWED_USERS,
    CONF_REDIRECT_URL,
    CONF_REFRESH_INTERVAL,
    CONF_REFRESH_TOKEN,
    DOMAIN,
)
from custom_components.somtoday.login_form import FormLoginError, School

from . import payloads

REDIRECT = "somtoday://nl.topicus.somtoday.leerling/oauth/callback?code=fictional-code"


@pytest.fixture
def mock_flow_api(tokens):
    """Patch the token exchange and the API calls the config flow makes."""
    with (
        patch(
            "custom_components.somtoday.config_flow.async_exchange_code",
            AsyncMock(return_value=tokens),
        ) as exchange,
        patch(
            "custom_components.somtoday.config_flow.SomtodayApiClient", autospec=True
        ) as client_class,
        patch(
            "custom_components.somtoday.async_setup_entry", AsyncMock(return_value=True)
        ),
    ):
        client = client_class.return_value
        client.async_get_account = AsyncMock(return_value=payloads.ACCOUNT)
        client.async_get_students = AsyncMock(return_value=payloads.STUDENTS["items"])
        yield exchange, client


async def _start(hass, route="user_link"):
    """Open the user flow, pick a route and return that step."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "user"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": route}
    )


async def test_form_offers_a_login_link(hass, mock_flow_api):
    result = await _start(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user_link"
    auth_url = result["description_placeholders"]["auth_url"]
    assert auth_url.startswith("https://inloggen.somtoday.nl/oauth2/authorize?")
    assert "code_challenge=" in auth_url


async def test_successful_login(hass, mock_flow_api):
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Somtoday (Fien Voorbeeld)"
    assert result["data"][CONF_REFRESH_TOKEN] == "fictional-refresh-token"
    assert result["data"][CONF_API_URL] == "https://api.example.invalid"
    assert result["result"].unique_id == "555000"


async def test_only_the_refresh_token_is_persisted(hass, mock_flow_api):
    """Access tokens live an hour; storing one would add risk, not value."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )
    assert "access_token" not in result["data"]
    assert "id_token" not in result["data"]


async def test_address_without_a_code(hass, mock_flow_api):
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: "https://example.invalid/nothing-here"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_url"}
    assert "code_challenge=" in result["description_placeholders"]["auth_url"]


async def test_login_page_address_gets_its_own_message(hass, mock_flow_api):
    """Copying the address bar before finishing the login is the common slip."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_REDIRECT_URL: "https://inloggen.somtoday.nl/?2&auth=eyJhbGciOiJSUzI1NiJ9.e30.s"},
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "login_page"}


async def test_a_wrong_paste_keeps_the_link_the_user_already_opened(
    hass, mock_flow_api
):
    """Regenerating here would break the login they have open in their browser.

    The code they are about to receive is bound to the challenge from the link
    they already followed, so handing them a new verifier would turn a
    recoverable typo into a PKCE mismatch and a second full login.
    """
    result = await _start(hass)
    original = result["description_placeholders"]["auth_url"]

    for pasted in (
        "https://example.invalid/nothing-here",
        "https://inloggen.somtoday.nl/?auth=still-on-the-login-page",
    ):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_REDIRECT_URL: pasted}
        )
        assert result["description_placeholders"]["auth_url"] == original

    # And the link that survived still completes the flow.
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_a_rejected_code_does_mint_a_new_link(hass, mock_flow_api):
    """A code that reached Somtoday is spent, so the old link is worthless."""
    exchange, _client = mock_flow_api
    exchange.side_effect = SomtodayInvalidAuth("dead code")

    result = await _start(hass)
    original = result["description_placeholders"]["auth_url"]

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["errors"] == {"base": "invalid_auth"}
    assert result["description_placeholders"]["auth_url"] != original


async def test_expired_code(hass, mock_flow_api):
    exchange, _client = mock_flow_api
    exchange.side_effect = SomtodayInvalidAuth("dead code")

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_auth"}


async def test_somtoday_unreachable(hass, mock_flow_api):
    exchange, _client = mock_flow_api
    exchange.side_effect = SomtodayAuthError("network down")

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}


async def test_api_error_while_identifying_the_account(hass, mock_flow_api):
    _exchange, client = mock_flow_api
    client.async_get_students.side_effect = SomtodayApiError(500)

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["errors"] == {"base": "cannot_connect"}


async def test_account_without_students(hass, mock_flow_api):
    _exchange, client = mock_flow_api
    client.async_get_students.return_value = []

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["errors"] == {"base": "no_students"}


async def test_duplicate_account_is_rejected(hass, config_entry, mock_flow_api):
    config_entry.add_to_hass(hass)

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_multiple_students_land_in_the_title(hass, mock_flow_api):
    _exchange, client = mock_flow_api
    client.async_get_students.return_value = payloads.STUDENTS_TWO["items"]

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["title"] == "Somtoday (Fien Voorbeeld, Joost Voorbeeld)"


# --------------------------------------------------------------------------
# Reauth
# --------------------------------------------------------------------------


async def _start_reauth(hass, config_entry, route="reauth_confirm"):
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_REAUTH, "entry_id": config_entry.entry_id},
        data=config_entry.data,
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "reauth"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": route}
    )


async def _start_reconfigure(hass, config_entry, route="reconfigure_link"):
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_RECONFIGURE, "entry_id": config_entry.entry_id},
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "reconfigure"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": route}
    )


async def test_reauth_updates_the_stored_token(hass, config_entry, mock_flow_api, tokens):
    config_entry.add_to_hass(hass)
    tokens.refresh_token = "fictional-refresh-token-2"

    result = await _start_reauth(hass, config_entry)
    assert result["step_id"] == "reauth_confirm"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "fictional-refresh-token-2"


async def test_reauth_with_a_different_account_aborts(
    hass, config_entry, mock_flow_api
):
    """Signing in as someone else must not silently rebind the entities."""
    config_entry.add_to_hass(hass)
    _exchange, client = mock_flow_api
    client.async_get_account.return_value = {
        "links": [{"id": 999999, "rel": "self", "type": "account.RAccount"}]
    }

    result = await _start_reauth(hass, config_entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "wrong_account"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "fictional-refresh-token"


async def test_reauth_error_re_renders_the_form(hass, config_entry, mock_flow_api):
    config_entry.add_to_hass(hass)
    exchange, _client = mock_flow_api
    exchange.side_effect = SomtodayInvalidAuth("dead code")

    result = await _start_reauth(hass, config_entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reauth_confirm"
    assert result["errors"] == {"base": "invalid_auth"}


# --------------------------------------------------------------------------
# Manual reconfigure
# --------------------------------------------------------------------------


async def test_reconfigure_replaces_the_stored_token(
    hass, config_entry, mock_flow_api, tokens
):
    """The integration menu can force a fresh login before automatic reauth."""
    config_entry.add_to_hass(hass)
    tokens.refresh_token = "manually-renewed-refresh-token"

    result = await _start_reconfigure(hass, config_entry)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure_link"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "manually-renewed-refresh-token"


async def test_reconfigure_with_a_different_account_aborts(
    hass, config_entry, mock_flow_api
):
    config_entry.add_to_hass(hass)
    _exchange, client = mock_flow_api
    client.async_get_account.return_value = {
        "links": [{"id": 999999, "rel": "self", "type": "account.RAccount"}]
    }

    result = await _start_reconfigure(hass, config_entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "wrong_account"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "fictional-refresh-token"


# --------------------------------------------------------------------------
# Options
# --------------------------------------------------------------------------


async def test_options_flow(hass, setup_integration):
    result = await hass.config_entries.options.async_init(setup_integration.entry_id)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "init"

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {CONF_REFRESH_INTERVAL: "60", CONF_DAYS_AHEAD: "21"},
    )
    await hass.async_block_till_done()

    assert result["type"] is FlowResultType.CREATE_ENTRY
    # Stored as integers, not the dropdown's strings.
    assert setup_integration.options == {
        CONF_REFRESH_INTERVAL: 60,
        CONF_DAYS_AHEAD: 21,
        CONF_PLANNER_ALLOWED_USERS: [],
        "grades_allowed_users": [],
        "absences_allowed_users": [],
        "measures_allowed_users": [],
        "messages_allowed_users": [],
    }


async def test_options_offer_real_users_per_category(hass, setup_integration, hass_admin_user):
    """Each confidential category gets its own list of real users."""
    result = await hass.config_entries.options.async_init(setup_integration.entry_id)
    schema = result["data_schema"].schema
    keys = {str(key) for key in schema}
    for category in ("grades", "absences", "measures", "messages"):
        assert f"{category}_allowed_users" in keys

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            CONF_REFRESH_INTERVAL: "30",
            CONF_DAYS_AHEAD: "56",
            "grades_allowed_users": [hass_admin_user.id],
        },
    )
    await hass.async_block_till_done()
    assert setup_integration.options["grades_allowed_users"] == [hass_admin_user.id]

async def test_options_default_to_the_eight_week_window(hass, setup_integration):
    """Eight weeks support the dashboard's future-week browser."""
    result = await hass.config_entries.options.async_init(setup_integration.entry_id)
    schema = result["data_schema"].schema
    default = next(
        key.default() for key in schema if key == CONF_DAYS_AHEAD
    )
    assert default == "56"


async def test_a_choice_that_no_longer_exists_falls_back(hass, config_entry, mock_api):
    """The 30-day window was replaced by a four-week one. An entry configured
    before that must not open the form with a blank dropdown, which reads as
    the setting having been lost."""
    config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(config_entry, options={CONF_DAYS_AHEAD: 30})
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()

    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    schema = result["data_schema"].schema
    default = next(key.default() for key in schema if key == CONF_DAYS_AHEAD)
    assert default == "56"


# --------------------------------------------------------------------------
# Username + password route
# --------------------------------------------------------------------------

SCHOOLS = [
    School(id="uuid-1", name="Lyceum Ypenburg", label="Lyceum Ypenburg - DEN HAAG"),
    School(id="uuid-2", name="Maerlant Lyceum", label="Maerlant Lyceum - DEN HAAG"),
]


@pytest.fixture
def mock_password_login(tokens):
    with (
        patch(
            "custom_components.somtoday.config_flow.async_search_schools",
            AsyncMock(return_value=SCHOOLS),
        ) as search,
        patch(
            "custom_components.somtoday.config_flow.async_password_login",
            AsyncMock(return_value=tokens),
        ) as login,
    ):
        yield search, login


async def _password_steps(hass, result, password="geheim"):
    assert result["step_id"] == "password_school"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "Lyceum"}
    )
    assert result["step_id"] == "password_login"
    return await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"school_id": "uuid-2", "username": " 123456 ", "password": password},
    )


async def test_reconfigure_with_password(
    hass, config_entry, mock_flow_api, mock_password_login, tokens
):
    config_entry.add_to_hass(hass)
    tokens.refresh_token = "password-refresh-token"
    search, login = mock_password_login

    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await _password_steps(hass, result)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "password-refresh-token"
    assert "geheim" not in str(config_entry.data)
    search.assert_awaited_once_with("Lyceum")
    _session, school, username, password = login.await_args.args
    assert (school.id, username, password) == ("uuid-2", "123456", "geheim")


async def test_reauth_with_password(
    hass, config_entry, mock_flow_api, mock_password_login, tokens
):
    config_entry.add_to_hass(hass)
    tokens.refresh_token = "password-refresh-token"

    result = await _start_reauth(hass, config_entry, "password_school")
    result = await _password_steps(hass, result)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert config_entry.data[CONF_REFRESH_TOKEN] == "password-refresh-token"


async def test_password_login_wrong_account_aborts(
    hass, config_entry, mock_flow_api, mock_password_login
):
    config_entry.add_to_hass(hass)
    _exchange, client = mock_flow_api
    client.async_get_account.return_value = {
        "links": [{"id": 999999, "rel": "self", "type": "account.RAccount"}]
    }
    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await _password_steps(hass, result)
    assert result["reason"] == "wrong_account"


@pytest.mark.parametrize(
    ("raised", "error"),
    [
        (FormLoginError("invalid_credentials", "Ongeldig wachtwoord"), "invalid_credentials"),
        (FormLoginError("sso_school", "login.microsoftonline.com"), "sso_school"),
        (FormLoginError("unsupported_step", "totpField"), "unsupported_step"),
        (SomtodayInvalidAuth("dead"), "invalid_auth"),
        (SomtodayAuthError("down"), "cannot_connect"),
    ],
)
async def test_password_login_errors_re_render_the_form(
    hass, config_entry, mock_flow_api, mock_password_login, raised, error
):
    config_entry.add_to_hass(hass)
    _search, login = mock_password_login
    login.side_effect = raised

    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await _password_steps(hass, result)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "password_login"
    assert result["errors"] == {"base": error}
    if isinstance(raised, FormLoginError):
        assert result["description_placeholders"]["detail"] == raised.detail
    # The username survives, the password is never echoed back as a default.
    schema = {str(k): k for k in result["data_schema"].schema}
    assert schema["username"].default() == "123456"
    assert not callable(getattr(schema["password"], "default", None)) or (
        schema["password"].default() in (None, "")
    )


async def test_password_school_not_found(
    hass, config_entry, mock_flow_api, mock_password_login
):
    config_entry.add_to_hass(hass)
    search, _login = mock_password_login
    search.return_value = []

    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "Nergens"}
    )
    assert result["step_id"] == "password_school"
    assert result["errors"] == {"school": "no_school"}


async def test_password_school_search_fails(
    hass, config_entry, mock_flow_api, mock_password_login
):
    config_entry.add_to_hass(hass)
    search, _login = mock_password_login
    search.side_effect = FormLoginError("cannot_connect", "HTTP 503")

    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "x"}
    )
    assert result["errors"] == {"base": "cannot_connect"}



async def test_password_login_can_remember_and_forget_credentials(
    hass, config_entry, mock_flow_api, mock_password_login
):
    config_entry.add_to_hass(hass)

    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "Lyceum"}
    )
    schema = {str(k): k for k in result["data_schema"].schema}
    assert schema["remember"].default() is False
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"school_id": "uuid-2", "username": "123456", "password": "geheim", "remember": True},
    )
    assert result["reason"] == "reconfigure_successful"
    assert config_entry.data["password"] == "geheim"
    assert config_entry.data["username"] == "123456"
    assert config_entry.data["school_id"] == "uuid-2"
    assert config_entry.data["school"] == "Maerlant Lyceum"

    # Next time the box starts ticked; unticking removes what was stored.
    result = await _start_reconfigure(hass, config_entry, "password_school")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "Lyceum"}
    )
    schema = {str(k): k for k in result["data_schema"].schema}
    assert schema["remember"].default() is True
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"school_id": "uuid-2", "username": "123456", "password": "geheim", "remember": False},
    )
    assert result["reason"] == "reconfigure_successful"
    assert "password" not in config_entry.data
    assert "username" not in config_entry.data
    assert config_entry.data[CONF_REFRESH_TOKEN]


async def test_browser_route_keeps_stored_credentials(
    hass, config_entry, mock_flow_api, tokens
):
    config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        config_entry, data={**config_entry.data, "username": "u", "password": "p", "school_id": "s"}
    )
    result = await _start_reconfigure(hass, config_entry)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_REDIRECT_URL: REDIRECT}
    )
    assert result["reason"] == "reconfigure_successful"
    assert config_entry.data["password"] == "p"


async def test_new_setup_with_password_and_remember(
    hass, mock_flow_api, mock_password_login
):
    result = await _start(hass, "password_school")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"school": "Lyceum"}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {"school_id": "uuid-2", "username": "123456", "password": "geheim", "remember": True},
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"]["password"] == "geheim"
    assert result["data"][CONF_REFRESH_TOKEN] == "fictional-refresh-token"
