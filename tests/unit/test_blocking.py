# SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What counts toward the ban of an address, what a ban stops, and which address of a proxied request it is about."""

import asyncio
import ipaddress

import pytest

import haproxy_agent as agent

from .test_route_verbs import IP, exapp, outcome, txn_vars

KEY = "unit-test-shared-key"
APP = exapp(
    {"url": "^/public$", "access_level": 0},
    {"url": "^/hook$", "access_level": 0, "bruteforce_protection": [401]},
    {"url": "^/user$", "access_level": 1},
    {"url": "^/admin$", "access_level": 2},
)
RIGHT_PASSWORD = {"authorization": "Basic cmlnaHQ="}
WRONG_PASSWORD = {"authorization": "x bAsIc d3Jvbmc="}  # Nextcloud reads this as Basic too
OPEN_PAGE = ("/exapps/app/public", {})
LOGGED_IN_PAGE = ("/exapps/app/user", {"cookie": "oc_sessionPassphrase=alice"})
CONTROL_API = ("/exapps/app_api/info", {"harp-shared-key": KEY})


def from_appapi(key: str) -> tuple[str, dict]:
    headers = {"ex-app-version": "1", "ex-app-id": "app", "ex-app-host": "127.0.0.1", "ex-app-port": "23000"}
    return "/exapps/app/init", {**headers, "authorization-app-api": "eA==", "harp-shared-key": key}


@pytest.fixture
def send(monkeypatch):
    """Send a request to the agent; Nextcloud knows the user `alice` by a session or the right password."""

    async def record(app_id):
        return APP if app_id == "app" else None

    async def user(_app_id, headers):
        known = "alice" in headers.get("cookie", "") or headers.get("authorization") == RIGHT_PASSWORD["authorization"]
        return agent.NcUser(user_id="alice" if known else "", access_level=1 if known else 0)

    monkeypatch.setattr(agent, "_get_or_fetch_exapp", record)
    monkeypatch.setattr(agent, "nc_get_user", user)

    def send(path, headers, times=1):
        text = "\n".join(f"{name}: {value}" for name, value in headers.items())
        cookie = headers.get("cookie", "").partition("=")[2]
        for _ in range(times):
            found = txn_vars(asyncio.run(agent.exapps_msg(path, text, ipaddress.ip_address(IP), cookie, "GET")))
        return "DROP" if found.get("bad_request") else "401" if found.get("unauthorized") else outcome(found)

    return send


@pytest.mark.parametrize(
    ("path", "headers", "answer"),
    [
        ("/exapps/app/user", {}, "403"),
        ("/exapps/app/user", {"cookie": "oc_sessionPassphrase=ended"}, "403"),
        ("/exapps/app/user", {"authorization": "Bearer token-of-the-exapp"}, "403"),
        ("/exapps/app/admin", LOGGED_IN_PAGE[1], "403"),
        ("/exapps/app/admin", RIGHT_PASSWORD, "403"),
        ("/exapps/app/missing.js", {}, "404"),
        ("/exapps/disabled/public", {}, "404"),
        ("/exapps/", {}, "404"),
        ("/exapps/app/../x", {}, "DROP"),
        ("/exapps/app/heartbeat", {}, "DROP"),
        ("/exapps/app_api/info", {}, "401"),
    ],
)
def test_a_refused_request_that_guesses_nothing_is_logged_but_never_counted(send, caplog, path, headers, answer):
    assert send(path, headers, times=30) == answer
    assert all(failures == [] for failures in agent.BLACKLIST_CACHE.values())
    assert caplog.text.count(f"(client_ip={IP})") == 30


def test_wrong_passwords_stop_only_further_passwords(send):
    assert send("/exapps/app/user", WRONG_PASSWORD, times=10) == "403"
    assert send("/exapps/app/user", WRONG_PASSWORD) == "DROP"
    assert send("/exapps/app/user", RIGHT_PASSWORD) == "DROP"  # or guessing could go on
    assert send("/exapps/app/public", RIGHT_PASSWORD) == "DROP"  # the ExApp would answer whether it is right
    for page in (OPEN_PAGE, LOGGED_IN_PAGE, ("/exapps/app/hook", {}), from_appapi(KEY), CONTROL_API):
        assert send(*page) == "ALLOW"


def test_expired_sessions_are_removed_when_another_one_is_recorded():
    user = agent.NcUser(user_id="", access_level=0)
    asyncio.run(agent.record_session("old", user))
    asyncio.run(agent.record_session("newer", user))
    assert list(agent.SESSION_CACHE) == ["old", "newer"]
    agent.SESSION_CACHE["old"] = (user, agent.SESSION_CACHE["old"][1] - 60)
    asyncio.run(agent.record_session("newest", user))
    assert list(agent.SESSION_CACHE) == ["newer", "newest"]


@pytest.mark.parametrize("guess", [from_appapi("wrong"), ("/exapps/app_api/info", {"harp-shared-key": "wrong"})])
def test_wrong_keys_stop_only_further_keys(send, guess):
    assert send(*guess, times=10) != "ALLOW"
    for request in (guess, from_appapi(KEY), CONTROL_API):
        assert send(*request) == "DROP"
    for page in (OPEN_PAGE, LOGGED_IN_PAGE, ("/exapps/app/hook", {}), ("/exapps/app/user", RIGHT_PASSWORD)):
        assert send(*page) == "ALLOW"


def test_listed_statuses_stop_only_the_routes_that_list_some(send):
    for _ in range(10):
        assert send("/exapps/app/hook", {}) == "ALLOW"
        asyncio.run(agent.exapps_response_status_msg(200, IP, "[401]"))
        asyncio.run(agent.exapps_response_status_msg(401, IP, "[401]"))
    assert send("/exapps/app/hook", {}) == "DROP"
    for page in (OPEN_PAGE, LOGGED_IN_PAGE, ("/exapps/app/user", RIGHT_PASSWORD), from_appapi(KEY), CONTROL_API):
        assert send(*page) == "ALLOW"


@pytest.mark.parametrize(
    ("direct", "headers", "address"),
    [
        ("198.51.100.7", {"x-forwarded-for": "203.0.113.1"}, "198.51.100.7"),  # not from a proxy
        ("10.0.0.5", {"x-forwarded-for": "198.51.100.7"}, "198.51.100.7"),
        ("10.0.0.5", {"x-forwarded-for": "203.0.113.1, 198.51.100.7"}, "198.51.100.7"),  # the client sent the first one
        ("10.0.0.5", {"x-forwarded-for": "203.0.113.1, 198.51.100.7, 10.0.0.9"}, "198.51.100.7"),  # two proxies
        ("10.0.0.5", {"x-forwarded-for": "198.51.100.7, ::ffff:10.0.0.9"}, "198.51.100.7"),  # a proxy on an IPv6 socket
        ("10.0.0.5", {"x-forwarded-for": "198.51.100.7, ::ffff:172.16.0.9"}, "198.51.100.7"),  # listed in this form
        ("10.0.0.5", {"x-forwarded-for": "10.0.0.20, 10.0.0.9"}, "10.0.0.20"),  # Nextcloud next to the proxies
        ("10.0.0.5", {"x-forwarded-for": "junk, 2001:db8::1,"}, "2001:db8::1"),
        ("10.0.0.5", {"x-forwarded-for": "198.51.100.7:51234, 10.0.0.9:443"}, "198.51.100.7"),
        ("10.0.0.5", {"x-forwarded-for": "203.0.113.1, unknown", "x-real-ip": "198.51.100.7"}, "10.0.0.5"),
        ("10.0.0.5", {"x-real-ip": "198.51.100.7"}, "198.51.100.7"),
        ("10.0.0.5", {"x-forwarded-for": "junk", "x-real-ip": "junk"}, "10.0.0.5"),
    ],
)
def test_the_address_of_a_client_behind_trusted_proxies(monkeypatch, direct, headers, address):
    trusted = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("::ffff:172.16.0.0/108")]
    monkeypatch.setattr(agent, "TRUSTED_PROXIES", trusted)
    assert str(agent.get_true_client_ip(ipaddress.ip_address(direct), headers)) == address
