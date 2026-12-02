"""Automatic re-login with stored credentials."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from aioresponses import aioresponses

from custom_components.somtoday import _stored_relogin
from custom_components.somtoday.api import SomtodayApiClient
from custom_components.somtoday.auth import (
    SomtodayAuth,
    SomtodayInvalidAuth,
    SomtodaySessionRejected,
    SomtodayTokens,
)
from custom_components.somtoday.const import TOKEN_URL

from . import payloads

STUDENTS_URL = "https://api.example.invalid/rest/v1/leerlingen"


def _tokens(access="old", expired=True):
    return SomtodayTokens(
        access_token=access,
        refresh_token="old-refresh",
        expires_at=datetime.now(timezone.utc)
        + (timedelta(seconds=-10) if expired else timedelta(hours=1)),
        api_url="https://api.example.invalid",
        tenant=None,
    )


@pytest.fixture
async def session():
    import aiohttp

    async with aiohttp.ClientSession() as s:
        yield s


async def test_dead_refresh_token_signs_in_again(session):
    persisted = []
    relogin = AsyncMock(return_value=_tokens("new", expired=False))
    auth = SomtodayAuth(session, _tokens(), on_tokens_updated=persisted.append, relogin=relogin)
    with aioresponses() as mocked:
        mocked.post(TOKEN_URL, status=400, payload={"error": "invalid_grant"})
        assert await auth.async_get_access_token() == "new"
    relogin.assert_awaited_once()
    assert persisted[-1].access_token == "new"


async def test_rejected_refresh_signs_in_again(session):
    relogin = AsyncMock(return_value=_tokens("new", expired=False))
    auth = SomtodayAuth(session, _tokens(), relogin=relogin)
    with aioresponses() as mocked:
        mocked.post(TOKEN_URL, status=403, repeat=True)
        assert await auth.async_get_access_token() == "new"


async def test_failed_relogin_falls_back_and_cools_down(session):
    relogin = AsyncMock(side_effect=RuntimeError("wrong password"))
    auth = SomtodayAuth(session, _tokens(), relogin=relogin)
    with aioresponses() as mocked:
        mocked.post(TOKEN_URL, status=400, payload={"error": "invalid_grant"}, repeat=True)
        with pytest.raises(SomtodayInvalidAuth):
            await auth.async_get_access_token()
        with pytest.raises(SomtodayInvalidAuth):
            await auth.async_get_access_token()
    relogin.assert_awaited_once()


async def test_without_stored_credentials_nothing_changes(session):
    auth = SomtodayAuth(session, _tokens())
    assert await auth.async_try_relogin() is False
    with aioresponses() as mocked:
        mocked.post(TOKEN_URL, status=403, repeat=True)
        with pytest.raises(SomtodaySessionRejected):
            await auth.async_get_access_token()


async def test_api_401_after_refresh_signs_in_again(session):
    relogin = AsyncMock(return_value=_tokens("new", expired=False))
    auth = SomtodayAuth(session, _tokens("cur", expired=False), relogin=relogin)
    client = SomtodayApiClient(session, auth)
    with aioresponses() as mocked:
        mocked.get(STUDENTS_URL, status=401)
        mocked.post(TOKEN_URL, payload=payloads.ROTATED_TOKEN_RESPONSE, status=200)
        mocked.get(STUDENTS_URL, status=401)
        mocked.get(STUDENTS_URL, payload=payloads.STUDENTS, status=200)
        students = await client.async_get_students()
    assert len(students) == 1
    relogin.assert_awaited_once()


async def test_stored_relogin_only_with_credentials(hass, config_entry, tokens, monkeypatch):
    assert _stored_relogin(hass, config_entry) is None

    from pytest_homeassistant_custom_component.common import MockConfigEntry

    entry = MockConfigEntry(
        domain="somtoday",
        data={
            **config_entry.data,
            "school_id": "uuid-2",
            "school": "Maerlant Lyceum",
            "username": "123456",
            "password": "geheim",
        },
    )
    login = AsyncMock(return_value=tokens)
    monkeypatch.setattr("custom_components.somtoday.async_password_login", login)
    relogin = _stored_relogin(hass, entry)
    assert await relogin() is tokens
    _session, school, username, password = login.await_args.args
    assert (school.id, school.name, username, password) == (
        "uuid-2",
        "Maerlant Lyceum",
        "123456",
        "geheim",
    )
