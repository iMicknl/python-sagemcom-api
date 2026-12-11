"""Basic client tests demonstrating mocking patterns for the Sagemcom API client."""

# pylint: disable=protected-access

import json
from copy import deepcopy
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import ClientSession, CookieJar
from yarl import URL

from sagemcom_api.client import SagemcomClient
from sagemcom_api.enums import ApiMode, EncryptionMethod
from sagemcom_api.exceptions import (
    AuthenticationException,
    BadRequestException,
    InvalidSessionException,
    LoginRetryErrorException,
    NonWritableParameterException,
    UnauthorizedException,
    UnknownException,
    UnknownPathException,
    UnsupportedHostException,
)


def test_constructor_preserves_legacy_positional_argument_order():
    """Existing positional session and TLS arguments should keep their meaning."""
    session = MagicMock(spec=ClientSession)

    client = SagemcomClient(
        "192.168.1.1",
        "admin",
        "password",
        EncryptionMethod.MD5,
        session,
        True,
        False,
    )

    assert client.session is session
    assert client.protocol == "https"
    assert client.api_mode == ApiMode.AUTO


@pytest.mark.asyncio
async def test_response_with_invalid_utf8_is_parsed():
    """Test malformed UTF-8 in a router response does not discard valid JSON."""
    response_body = b'{"reply":{"error":{"description":"XMO_REQUEST_NO_ERR"},"value":"invalid \x8e byte"}}'
    invalid_byte = response_body.index(b"\x8e")
    decode_error = UnicodeDecodeError("utf-8", response_body, invalid_byte, invalid_byte + 1, "invalid start byte")

    response = AsyncMock()
    response.status = 200
    response.json = AsyncMock(side_effect=decode_error)
    response.read = AsyncMock(return_value=response_body)
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.post.return_value = response
    client = SagemcomClient(host="192.168.1.1", username="admin", password="admin", session=session)

    result = await client._SagemcomClient__send("http://192.168.1.1/ws", {})

    assert result["reply"]["value"] == "invalid � byte"


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["get", "HEAD"])
async def test_rest_request_query_methods_use_params(method):
    """GET and HEAD requests should carry values in the query string."""
    response = AsyncMock()
    response.status = 204
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
    )
    request_data = {"filter": "online devices"}

    await client._SagemcomClient__rest_request(method, "/api/v1/hosts", request_data)

    session.request.assert_called_once_with(
        method.upper(),
        "http://192.168.1.1/api/v1/hosts",
        params=request_data,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["post", "PUT", "patch"])
async def test_rest_request_body_methods_use_form_data(method):
    """Body methods should pass mappings as form data."""
    response = AsyncMock()
    response.status = 204
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
    )
    request_data = {"login": "admin", "password": "secret value"}

    await client._SagemcomClient__rest_request(method, "/api/v1/login", request_data)

    session.request.assert_called_once_with(
        method.upper(),
        "http://192.168.1.1/api/v1/login",
        data=request_data,
    )


@pytest.mark.asyncio
async def test_rest_request_bad_request_raises_bad_request_exception():
    """HTTP 400 should remain distinct from authentication failures."""
    response = AsyncMock()
    response.status = 400
    response.text = AsyncMock(return_value="bad request")
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
    )

    with pytest.raises(BadRequestException, match="bad request"):
        await client._SagemcomClient__rest_request("GET", "/api/v1/hosts")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_rest_request_unauthorized_statuses_raise_unauthorized(status):
    """HTTP authentication statuses should raise UnauthorizedException."""
    response = AsyncMock()
    response.status = status
    response.text = AsyncMock(return_value="unauthorized")
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
    )

    with pytest.raises(UnauthorizedException, match="unauthorized"):
        await client._SagemcomClient__rest_request("GET", "/api/v1/hosts")


@pytest.mark.asyncio
@pytest.mark.parametrize("api_mode", [ApiMode.LEGACY, ApiMode.AUTO])
async def test_default_legacy_cookie_policy_rejects_ip_cookies(api_mode):
    """Legacy-capable sessions should retain aiohttp's safe cookie policy."""
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        api_mode=api_mode,
    )
    try:
        router_url = URL("http://192.168.1.1/")
        client.session.cookie_jar.update_cookies({"session": "legacy-cookie"}, response_url=router_url)

        assert "session" not in client.session.cookie_jar.filter_cookies(router_url)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_default_rest_cookie_policy_accepts_ip_cookies():
    """A library-owned REST session should retain cookies from an IP host."""
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        api_mode=ApiMode.REST,
    )
    try:
        router_url = URL("http://192.168.1.1/")
        client.session.cookie_jar.update_cookies({"session": "rest-cookie"}, response_url=router_url)

        cookies = client.session.cookie_jar.filter_cookies(router_url)
        assert cookies["session"].value == "rest-cookie"
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_supplied_rest_session_and_cookie_jar_are_unchanged():
    """REST mode should preserve caller-owned session policy and identity."""
    cookie_jar = CookieJar()
    session = ClientSession(cookie_jar=cookie_jar)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        api_mode=ApiMode.REST,
        session=session,
    )
    try:
        assert client.session is session
        assert client.session.cookie_jar is cookie_jar
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_login_success(mock_session_factory, login_success_response):
    """Test successful login with mocked session.

    Demonstrates:
    - Mocking aiohttp session at session.post level
    - Successful login flow with session_id and nonce exchange
    - Using fixture-based API responses
    """
    # Arrange: Create mock session with successful login response
    mock_session = mock_session_factory([login_success_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )

    # Act: Perform login
    result = await client.login()

    # Assert: Verify login succeeded and session state was updated
    assert result is True
    assert client._session_id == 12345
    assert client._server_nonce == "abcdef1234567890"
    assert client._request_id == 0  # Login is first request (id=0)


@pytest.mark.asyncio
async def test_login_authentication_error(mock_session_factory, login_auth_error_response):
    """Test login raises AuthenticationException on XMO_AUTHENTICATION_ERR.

    Demonstrates:
    - Mocking error responses from the API
    - Exception handling for authentication failures
    - Action-level error handling (XMO_REQUEST_ACTION_ERR + XMO_AUTHENTICATION_ERR)
    """
    # Arrange: Create mock session with authentication error response
    mock_session = mock_session_factory([login_auth_error_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="wrong_password",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )

    # Act & Assert: Verify AuthenticationException is raised
    with pytest.raises(AuthenticationException) as exc_info:
        await client.login()

    # Verify exception contains error details
    assert "XMO_AUTHENTICATION_ERR" in str(exc_info.value)


@pytest.mark.asyncio
async def test_logout_accepts_an_already_closed_session(mock_session_factory, login_success_response, login_invalid_session_response):
    """A retried logout whose first attempt went through finds the session closed, which is what logout is for."""
    mock_session = mock_session_factory([login_success_response, login_invalid_session_response])
    client = SagemcomClient("192.168.1.1", "admin", "admin", EncryptionMethod.SHA512, session=mock_session)
    await client.login()

    await client.logout()

    assert client._session_id == -1


@pytest.mark.asyncio
async def test_get_value_by_xpath_url_encoding(mock_session_factory, login_success_response, xpath_value_response):
    """Test XPath values are URL-encoded with safe characters preserved.

    Demonstrates:
    - XPath URL encoding behavior
    - Preservation of safe characters: /=[]'
    - Multiple mock responses in sequence (login, then XPath query)
    - Accessing request payload to validate encoding
    """
    # Arrange: Create mock session with login and XPath responses
    mock_session = mock_session_factory([login_success_response, xpath_value_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )

    # Login first
    await client.login()

    # Act: Query XPath with characters that need encoding
    xpath = "Device/WiFi/Radios/Radio[Alias='RADIO2G4']/Status"
    result = await client.get_value_by_xpath(xpath)

    # Assert: Verify result contains expected data
    assert result == "UP"

    # Verify two POST requests were made (login + XPath query)
    assert mock_session.post.call_count == 2

    # Verify XPath was properly URL-encoded in the request
    # Note: Detailed XPath encoding validation (safe characters /=[]')
    # will be covered later


@pytest.mark.asyncio
async def test_get_value_by_xpath_invalid_path(mock_session_factory, xpath_invalid_path_response):
    """Test XMO_INVALID_PATH_ERR raises UnknownPathException with error details."""
    mock_session = mock_session_factory([xpath_invalid_path_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )

    with pytest.raises(UnknownPathException) as exc_info:
        await client.get_value_by_xpath("Device/Unsupported/Path")

    assert exc_info.value.args == (
        {
            "code": 16777242,
            "description": "XMO_INVALID_PATH_ERR",
        },
    )
    assert mock_session.post.call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["SGFm100330", "MyHomeWiFi", True, False])
async def test_get_value_by_xpath_returns_plain_values_unchanged(mock_session_factory, xpath_value_response, value):
    """Only keys are rewritten to snake_case, a plain value comes back as the router sent it."""
    response = deepcopy(xpath_value_response)
    response["reply"]["actions"][0]["callbacks"][0]["parameters"]["value"] = value
    client = SagemcomClient("192.168.1.1", "admin", "admin", EncryptionMethod.SHA512, session=mock_session_factory([response]))

    result = await client.get_value_by_xpath("Device/DeviceInfo/SoftwareVersion")

    assert result == value
    assert type(result) is type(value)


@pytest.mark.asyncio
async def test_login_with_preconfigured_fixture(mock_client_sha512):
    """Test login using pre-configured client fixture.

    Demonstrates:
    - Using pre-configured client fixtures for concise tests
    - SHA512 encryption method configuration
    - Reduced boilerplate for common test scenarios
    """
    # Arrange: Use pre-configured mock client fixture
    client = mock_client_sha512

    # Act: Login with pre-configured client (no setup needed)
    result = await client.login()

    # Assert: Verify login succeeded and encryption method is SHA512
    assert result is True
    assert client.authentication_method == EncryptionMethod.SHA512
    assert client._session_id == 12345
    assert client._server_nonce == "abcdef1234567890"


@pytest.mark.asyncio
async def test_login_auto_fallback_preserves_supplied_cookie_jar():
    """AUTO fallback should not mutate a caller-owned session or cookie jar."""
    mock_session = MagicMock(spec=ClientSession)
    mock_session.close = AsyncMock()
    supplied_cookie_jar = CookieJar()
    mock_session.cookie_jar = supplied_cookie_jar

    legacy_response = AsyncMock()
    legacy_response.status = 503
    legacy_response.text = AsyncMock(return_value="<html>503 Service Unavailable</html>")
    legacy_response.__aenter__ = AsyncMock(return_value=legacy_response)
    legacy_response.__aexit__ = AsyncMock(return_value=None)
    mock_session.post.return_value = legacy_response

    rest_response = AsyncMock()
    rest_response.status = 204
    rest_response.text = AsyncMock(return_value="")
    rest_response.__aenter__ = AsyncMock(return_value=rest_response)
    rest_response.__aexit__ = AsyncMock(return_value=None)
    mock_session.request.return_value = rest_response

    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
        api_mode=ApiMode.AUTO,
    )

    result = await client.login()

    assert result is True
    assert client.active_api_mode == ApiMode.REST
    assert client.session is mock_session
    assert client.session.cookie_jar is supplied_cookie_jar
    assert mock_session.post.call_count == 1
    assert mock_session.request.call_count == 1


@pytest.mark.asyncio
async def test_auto_fallback_replaces_library_owned_session_for_ip_cookies():
    """AUTO should replace only its own safe session when REST is selected."""
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        api_mode=ApiMode.AUTO,
    )
    original_session = client.session
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=UnknownException("<html>service unavailable</html>"))
    client._SagemcomClient__rest_login = AsyncMock(return_value=True)

    try:
        result = await client.login()

        assert result is True
        assert client.session is not original_session
        assert original_session.closed

        router_url = URL("http://192.168.1.1/")
        client.session.cookie_jar.update_cookies({"session": "rest-cookie"}, response_url=router_url)
        cookies = client.session.cookie_jar.filter_cookies(router_url)
        assert cookies["session"].value == "rest-cookie"
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_auto_failed_rest_fallback_restores_legacy_session():
    """A legacy router whose REST login also fails should keep its legacy error and safe session."""
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        api_mode=ApiMode.AUTO,
    )
    legacy_error = UnknownException("<html>service unavailable</html>")
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=legacy_error)
    client._SagemcomClient__rest_request = AsyncMock(side_effect=UnsupportedHostException("not found"))

    try:
        with pytest.raises(UnknownException) as exc_info:
            await client.login()

        assert exc_info.value is legacy_error
        assert client.active_api_mode == ApiMode.LEGACY

        router_url = URL("http://192.168.1.1/")
        client.session.cookie_jar.update_cookies({"session": "legacy-cookie"}, response_url=router_url)
        assert "session" not in client.session.cookie_jar.filter_cookies(router_url)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_auto_rest_fallback_rejected_credentials_raise_authentication_error():
    """A REST login rejection after fallback should surface as an authentication failure."""
    session = MagicMock(spec=ClientSession)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="wrong",
        session=session,
        api_mode=ApiMode.AUTO,
    )
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=UnknownException("<html>service unavailable</html>"))
    client._SagemcomClient__rest_request = AsyncMock(side_effect=UnauthorizedException("unauthorized"))

    with pytest.raises(AuthenticationException):
        await client.login()

    assert client.active_api_mode == ApiMode.LEGACY


@pytest.mark.asyncio
async def test_get_encryption_method_returns_none_when_no_legacy_method_matches():
    """Legacy detection should keep returning None when every method is rejected."""
    session = MagicMock(spec=ClientSession)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="wrong",
        session=session,
        api_mode=ApiMode.AUTO,
    )
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=AuthenticationException("rejected"))
    client._SagemcomClient__rest_request = AsyncMock()

    assert await client.get_encryption_method() is None
    client._SagemcomClient__rest_request.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("method_name", ["login", "get_encryption_method"])
async def test_auto_login_lockout_never_falls_back_to_rest(method_name, mock_session_factory, login_retry_error_response):
    """A legacy login lockout must stop AUTO mode instead of trying REST."""
    mock_session = mock_session_factory([login_retry_error_response] * 3)
    client = SagemcomClient("192.168.1.1", "admin", "admin", session=mock_session)
    client._SagemcomClient__rest_request = AsyncMock()

    with pytest.raises(LoginRetryErrorException):
        await getattr(client, method_name)()

    assert mock_session.post.call_count == 1
    client._SagemcomClient__rest_request.assert_not_awaited()
    assert client.active_api_mode == ApiMode.LEGACY


@pytest.mark.asyncio
async def test_get_encryption_method_auto_detects_rest_firmware():
    """AUTO detection should report NONE only after a REST login succeeds."""
    session = MagicMock(spec=ClientSession)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.AUTO,
    )
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=UnknownException("<html>service unavailable</html>"))
    client._SagemcomClient__rest_request = AsyncMock(return_value=None)

    assert await client.get_encryption_method() == EncryptionMethod.NONE
    assert client.authentication_method == EncryptionMethod.NONE
    assert client.active_api_mode == ApiMode.REST
    endpoints = [call.args[1] for call in client._SagemcomClient__rest_request.await_args_list]
    assert endpoints == ["/api/v1/login", "/api/v1/logout"]


@pytest.mark.asyncio
async def test_get_encryption_method_rest_returns_none():
    """REST mode should immediately signal that no encryption method is needed."""
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        api_mode=ApiMode.REST,
    )

    result = await client.get_encryption_method()

    assert result == EncryptionMethod.NONE
    await client.close()


@pytest.mark.asyncio
async def test_probe_rest_bad_request_allows_legacy_encryption_detection():
    """A rejected REST probe should not prevent legacy mode detection."""
    rest_response = AsyncMock()
    rest_response.status = 400
    rest_response.text = AsyncMock(return_value="REST unavailable")
    rest_response.__aenter__ = AsyncMock(return_value=rest_response)
    rest_response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = rest_response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.AUTO,
    )
    client._SagemcomClient__legacy_login = AsyncMock(return_value=True)

    result = await client.get_encryption_method()

    assert result == EncryptionMethod.MD5
    client._SagemcomClient__legacy_login.assert_awaited_once()


@pytest.mark.asyncio
async def test_dual_stack_auto_prefers_working_legacy_encryption():
    """AUTO encryption detection should prefer legacy when both APIs work."""
    rest_response = AsyncMock()
    rest_response.status = 204
    rest_response.__aenter__ = AsyncMock(return_value=rest_response)
    rest_response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = rest_response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.AUTO,
    )
    client._SagemcomClient__legacy_login = AsyncMock(return_value=True)

    result = await client.get_encryption_method()

    assert result == EncryptionMethod.MD5
    client._SagemcomClient__legacy_login.assert_awaited_once()


@pytest.mark.asyncio
async def test_legacy_mode_never_probes_rest_during_encryption_detection():
    """Explicit legacy mode should not silently switch transports."""
    session = MagicMock(spec=ClientSession)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.LEGACY,
    )
    client._SagemcomClient__legacy_login = AsyncMock(side_effect=UnsupportedHostException("legacy unavailable"))
    client._SagemcomClient__rest_login = AsyncMock(return_value=True)

    with pytest.raises(UnsupportedHostException, match="legacy unavailable"):
        await client.get_encryption_method()

    client._SagemcomClient__rest_login.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {},
        [],
        ["not a mapping"],
        [{"device": []}],
    ],
)
async def test_device_info_rest_rejects_malformed_shapes(payload):
    """Malformed required REST device containers should raise a library error."""
    response = AsyncMock()
    response.status = 200
    response.json = AsyncMock(return_value=payload)
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )

    with pytest.raises(UnknownException, match="/api/v1/device"):
        await client.get_device_info()


@pytest.mark.asyncio
async def test_device_info_rest_ignores_malformed_optional_running():
    """Malformed optional running data should omit the software version."""
    response = AsyncMock()
    response.status = 200
    response.json = AsyncMock(
        return_value=[
            {
                "device": {
                    "wan_mac_address": "aa:bb:cc:dd:ee:ff",
                    "running": [],
                }
            }
        ]
    )
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )

    device_info = await client.get_device_info()

    assert device_info.mac_address == "aa:bb:cc:dd:ee:ff"
    assert device_info.software_version is None


@pytest.mark.asyncio
async def test_get_hosts_rest_mode():
    """get_hosts should parse wifi and ethernet devices on REST firmware."""
    mock_session = MagicMock(spec=ClientSession)
    mock_session.close = AsyncMock()

    login_response = AsyncMock()
    login_response.status = 204
    login_response.text = AsyncMock(return_value="")
    login_response.__aenter__ = AsyncMock(return_value=login_response)
    login_response.__aexit__ = AsyncMock(return_value=None)

    home_payload = [
        {
            "wirelessListDevice": [
                {
                    "id": 1,
                    "hostname": "wifi-device",
                    "friendlyname": "wifi-device",
                    "macAddress": "aa:bb:cc:dd:ee:ff",
                    "ipAddress": "192.168.1.2",
                    "active": True,
                    "devicetype": "MISCELLANEOUS",
                }
            ],
            "ethernetListDevice": [
                {
                    "id": 2,
                    "hostname": "lan-device",
                    "friendlyname": "lan-device",
                    "macAddress": "11:22:33:44:55:66",
                    "ipAddress": "192.168.1.3",
                    "active": True,
                    "devicetype": "MISCELLANEOUS",
                }
            ],
        }
    ]
    hosts_response = AsyncMock()
    hosts_response.status = 200
    hosts_response.json = AsyncMock(return_value=home_payload)
    hosts_response.__aenter__ = AsyncMock(return_value=hosts_response)
    hosts_response.__aexit__ = AsyncMock(return_value=None)

    mock_session.request.side_effect = [login_response, hosts_response]

    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=mock_session,
        api_mode=ApiMode.REST,
    )

    await client.login()
    devices = await client.get_hosts()

    assert len(devices) == 2
    assert devices[0].host_name == "wifi-device"
    assert devices[0].interface_type == "wifi"
    assert devices[1].host_name == "lan-device"
    assert devices[1].interface_type == "ethernet"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "home_payload",
    [
        [{"unexpected": "shape"}],
        [{"wirelessListDevice": None}],
    ],
)
async def test_get_hosts_rest_fallbacks_to_hosts_endpoint(home_payload):
    """/api/v1/hosts should be used when /api/v1/home response is invalid."""
    mock_session = MagicMock(spec=ClientSession)
    mock_session.close = AsyncMock()

    login_response = AsyncMock()
    login_response.status = 204
    login_response.text = AsyncMock(return_value="")
    login_response.__aenter__ = AsyncMock(return_value=login_response)
    login_response.__aexit__ = AsyncMock(return_value=None)

    home_response = AsyncMock()
    home_response.status = 200
    home_response.json = AsyncMock(return_value=home_payload)
    home_response.__aenter__ = AsyncMock(return_value=home_response)
    home_response.__aexit__ = AsyncMock(return_value=None)

    hosts_payload = [
        {
            "id": 7,
            "hostname": "tablet",
            "friendlyname": "tablet",
            "macAddress": "aa:aa:aa:aa:aa:aa",
            "ipAddress": "192.168.1.50",
            "active": "true",
            "interfaceType": "wireless",
            "devicetype": "TABLET",
        }
    ]
    hosts_response = AsyncMock()
    hosts_response.status = 200
    hosts_response.json = AsyncMock(return_value=hosts_payload)
    hosts_response.__aenter__ = AsyncMock(return_value=hosts_response)
    hosts_response.__aexit__ = AsyncMock(return_value=None)

    mock_session.request.side_effect = [login_response, home_response, hosts_response]

    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=mock_session,
        api_mode=ApiMode.REST,
    )

    await client.login()
    devices = await client.get_hosts(only_active=True)

    assert len(devices) == 1
    assert devices[0].host_name == "tablet"
    assert devices[0].interface_type == "wifi"
    assert devices[0].active is True


@pytest.mark.asyncio
async def test_get_hosts_rest_fallbacks_on_home_400():
    """/api/v1/hosts should be tried when /api/v1/home returns HTTP 400."""
    mock_session = MagicMock(spec=ClientSession)
    mock_session.close = AsyncMock()

    login_response = AsyncMock()
    login_response.status = 204
    login_response.text = AsyncMock(return_value="")
    login_response.__aenter__ = AsyncMock(return_value=login_response)
    login_response.__aexit__ = AsyncMock(return_value=None)

    home_response = AsyncMock()
    home_response.status = 400
    home_response.text = AsyncMock(return_value='{"exception":{"domain":"/api/v1/home"}}')
    home_response.__aenter__ = AsyncMock(return_value=home_response)
    home_response.__aexit__ = AsyncMock(return_value=None)

    hosts_payload = [
        {
            "id": 3,
            "hostname": "phone",
            "friendlyname": "phone",
            "macAddress": "de:ad:be:ef:00:01",
            "ipAddress": "192.168.1.25",
            "active": True,
            "interfaceType": "wireless",
            "devicetype": "SMARTPHONE",
        }
    ]
    hosts_response = AsyncMock()
    hosts_response.status = 200
    hosts_response.json = AsyncMock(return_value=hosts_payload)
    hosts_response.__aenter__ = AsyncMock(return_value=hosts_response)
    hosts_response.__aexit__ = AsyncMock(return_value=None)

    mock_session.request.side_effect = [login_response, home_response, hosts_response]

    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=mock_session,
        api_mode=ApiMode.REST,
    )

    await client.login()
    devices = await client.get_hosts()

    assert len(devices) == 1
    assert devices[0].host_name == "phone"
    assert devices[0].interface_type == "wifi"


@pytest.mark.asyncio
async def test_get_hosts_rest_trusts_empty_home_host_lists():
    """A recognised but empty /api/v1/home payload means no hosts, not an unsupported endpoint."""
    session = MagicMock(spec=ClientSession)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )
    client._SagemcomClient__rest_request = AsyncMock(return_value=[{"wirelessListDevice": [], "ethernetListDevice": []}])

    assert await client.get_hosts() == []
    client._SagemcomClient__rest_request.assert_awaited_once_with("GET", "/api/v1/home")


@pytest.mark.asyncio
async def test_hosts_rest_fallback_does_not_swallow_authentication_errors():
    """Authentication failures from the preferred endpoint should propagate."""
    response = AsyncMock()
    response.status = 401
    response.text = AsyncMock(return_value="unauthorized")
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )

    with pytest.raises(UnauthorizedException, match="unauthorized"):
        await client.get_hosts()

    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_hosts_rest_fallback_does_not_swallow_transport_errors():
    """Transport failures from the preferred endpoint should propagate."""
    session = MagicMock(spec=ClientSession)
    session.request.side_effect = ConnectionError("transport failed")
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )

    with pytest.raises(ConnectionError, match="transport failed"):
        await client.get_hosts()

    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_hosts_rest_fallback_does_not_swallow_unrelated_bad_request():
    """Only the known unsupported-home response should trigger fallback."""
    response = AsyncMock()
    response.status = 400
    response.text = AsyncMock(return_value='{"exception":{"domain":"other"}}')
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)

    session = MagicMock(spec=ClientSession)
    session.request.return_value = response
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=session,
        api_mode=ApiMode.REST,
    )

    with pytest.raises(BadRequestException):
        await client.get_hosts()

    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_reboot_rest_mode():
    """Reboot should call REST endpoint on REST firmware."""
    mock_session = MagicMock(spec=ClientSession)
    mock_session.close = AsyncMock()

    login_response = AsyncMock()
    login_response.status = 204
    login_response.text = AsyncMock(return_value="")
    login_response.__aenter__ = AsyncMock(return_value=login_response)
    login_response.__aexit__ = AsyncMock(return_value=None)

    reboot_response = AsyncMock()
    reboot_response.status = 204
    reboot_response.text = AsyncMock(return_value="")
    reboot_response.__aenter__ = AsyncMock(return_value=reboot_response)
    reboot_response.__aexit__ = AsyncMock(return_value=None)

    mock_session.request.side_effect = [login_response, reboot_response]

    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        session=mock_session,
        api_mode=ApiMode.REST,
    )

    await client.login()
    result = await client.reboot()

    assert result is None
    assert mock_session.request.call_count == 2
    reboot_call = mock_session.request.call_args_list[1]
    assert reboot_call.args[0] == "POST"
    assert reboot_call.args[1].endswith("/api/v1/device/reboot")


@pytest.mark.asyncio
async def test_get_value_by_xpath_suppresses_unknown_path(mock_session_factory, login_success_response, xpath_unknown_path_error_response):
    """Test that ignore_unknown_paths=True returns None for UnknownPathException."""
    mock_session = mock_session_factory([login_success_response, xpath_unknown_path_error_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    result = await client.get_value_by_xpath("Device/NonExistent", ignore_unknown_paths=True)

    assert result is None


@pytest.mark.asyncio
async def test_get_value_by_xpath_raises_unknown_path_when_not_suppressed(
    mock_session_factory, login_success_response, xpath_unknown_path_error_response
):
    """Test that ignore_unknown_paths=False (default) raises UnknownPathException."""
    mock_session = mock_session_factory([login_success_response, xpath_unknown_path_error_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    with pytest.raises(UnknownPathException):
        await client.get_value_by_xpath("Device/NonExistent")


@pytest.mark.asyncio
async def test_get_value_by_xpath_still_raises_auth_error_when_suppressed(
    mock_session_factory, login_success_response, login_auth_error_response
):
    """Test that ignore_unknown_paths=True still raises AuthenticationException."""
    # Auth errors trigger one re-login and retry (max_tries=2) before propagating.
    mock_session = mock_session_factory([login_success_response, login_auth_error_response] * 2)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    with pytest.raises(AuthenticationException):
        await client.get_value_by_xpath("Device/DeviceInfo", ignore_unknown_paths=True)

    assert mock_session.post.call_count == 4


@pytest.mark.asyncio
async def test_get_values_by_xpaths_suppresses_unknown_path_per_action(
    mock_session_factory, login_success_response, xpaths_mixed_errors_response
):
    """Suppressed unknown-path actions return None while other values are preserved."""
    mock_session = mock_session_factory([login_success_response, xpaths_mixed_errors_response])
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    result = await client.get_values_by_xpaths(
        {
            "mac_address": "Device/DeviceInfo/MACAddress",
            "model_number": "Device/DeviceInfo/ModelNumber",
        },
        ignore_unknown_paths=True,
    )

    assert result["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert result["model_number"] is None


@pytest.mark.asyncio
async def test_get_values_by_xpaths_still_raises_auth_error_when_suppressed(
    mock_session_factory, login_success_response, login_auth_error_response
):
    """A suppressed call still raises AuthenticationException instead of swallowing it."""
    # Auth errors trigger one re-login and retry (max_tries=2) before propagating.
    mock_session = mock_session_factory([login_success_response, login_auth_error_response] * 2)
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    with pytest.raises(AuthenticationException):
        await client.get_values_by_xpaths(
            {"mac_address": "Device/DeviceInfo/MACAddress"},
            ignore_unknown_paths=True,
        )

    assert mock_session.post.call_count == 4


@pytest.mark.asyncio
async def test_get_device_info_falls_back_when_aggregate_path_unknown(
    mock_session_factory,
    login_success_response,
    xpath_unknown_path_error_response,
    device_info_fallback_partial_response,
):
    """A device missing the aggregate DeviceInfo path still yields a DeviceInfo.

    The aggregate probe raises UnknownPathException, triggering the per-attribute
    fallback. There, the unknown ModelNumber is tolerated (returned as None) while
    the remaining attributes are populated.
    """
    mock_session = mock_session_factory(
        [
            login_success_response,
            xpath_unknown_path_error_response,
            device_info_fallback_partial_response,
        ]
    )
    client = SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=mock_session,
    )
    await client.login()

    info = await client.get_device_info()

    assert info.mac_address == "AA:BB:CC:DD:EE:FF"
    assert info.model_name is None  # ModelNumber was unknown, tolerated
    assert info.model_number == "F5364"
    assert info.serial_number == "SN123456789"
    assert info.software_version == "1.2.3"
    assert info.manufacturer == "Sagemcom"


def _reply(request_error: str, action_errors: list[str]) -> dict:
    """Build a JSON-req reply whose actions carry no values."""
    return {
        "reply": {
            "uid": 0,
            "id": 1,
            "error": {"code": 1, "description": request_error},
            "actions": [
                {"uid": i + 1, "id": i, "error": {"code": 1, "description": desc}, "callbacks": []} for i, desc in enumerate(action_errors)
            ],
            "events": [],
        }
    }


def _md5_client(session) -> SagemcomClient:
    return SagemcomClient(
        host="192.168.1.1",
        username="admin",
        password="admin",
        authentication_method=EncryptionMethod.MD5,
        session=session,
    )


@pytest.mark.asyncio
async def test_get_values_by_xpaths_ignores_invalid_path_per_action(
    mock_session_factory, login_success_response, xpaths_mixed_errors_response
):
    """XMO_INVALID_PATH_ERR is treated as a missing path, like XMO_UNKNOWN_PATH_ERR."""
    mixed_response = deepcopy(xpaths_mixed_errors_response)
    mixed_response["reply"]["actions"][1]["error"] = {"code": 16777242, "description": "XMO_INVALID_PATH_ERR"}
    client = _md5_client(mock_session_factory([login_success_response, mixed_response]))
    await client.login()

    result = await client.get_values_by_xpaths(
        {"mac_address": "Device/DeviceInfo/MACAddress", "model_number": "Device/DeviceInfo/ModelNumber"},
        ignore_unknown_paths=True,
    )

    assert result == {"mac_address": "AA:BB:CC:DD:EE:FF", "model_number": None}


@pytest.mark.parametrize("ignore_unknown_paths", [False, True])
@pytest.mark.asyncio
async def test_request_level_auth_error_is_not_masked_by_action_placeholder(
    mock_session_factory, login_success_response, ignore_unknown_paths
):
    """Request-level XMO_AUTHENTICATION_ERR raises, even when actions only report an unknown path."""
    auth_error = _reply("XMO_AUTHENTICATION_ERR", ["XMO_UNKNOWN_PATH_ERR"])
    mock_session = mock_session_factory([login_success_response, auth_error] * 2)
    client = _md5_client(mock_session)
    await client.login()

    with pytest.raises(AuthenticationException):
        await client.get_value_by_xpath("Device/DeviceInfo/ModelNumber", ignore_unknown_paths=ignore_unknown_paths)

    # Re-login and retry once, as for action-level authentication errors.
    assert mock_session.post.call_count == 4


@pytest.mark.asyncio
async def test_invalid_session_relogs_in_and_retries(
    mock_session_factory, login_success_response, login_invalid_session_response, xpath_value_response
):
    """An invalidated session is transient: log in again and retry the request (#520)."""
    mock_session = mock_session_factory(
        [login_success_response, login_invalid_session_response, login_success_response, xpath_value_response]
    )
    client = _md5_client(mock_session)
    await client.login()

    value = await client.get_value_by_xpath("Device/WiFi/Radios/Radio[@uid='1']/Status", ignore_unknown_paths=True)

    assert value == "UP"
    assert mock_session.post.call_count == 4


@pytest.mark.asyncio
async def test_invalid_session_propagates_after_retry(mock_session_factory, login_success_response, login_invalid_session_response):
    """A session that stays invalid surfaces as InvalidSessionException, not an auth failure."""
    mock_session = mock_session_factory([login_success_response, login_invalid_session_response] * 2)
    client = _md5_client(mock_session)
    await client.login()

    with pytest.raises(InvalidSessionException):
        await client.get_value_by_xpath("Device/DeviceInfo")


@pytest.mark.asyncio
async def test_set_value_by_xpath_still_raises_action_errors(mock_session_factory):
    """Requests other than getters keep raising action-level errors."""
    client = _md5_client(mock_session_factory([_reply("XMO_REQUEST_ACTION_ERR", ["XMO_NON_WRITABLE_PARAMETER_ERR"])]))

    with pytest.raises(NonWritableParameterException):
        await client.set_value_by_xpath("Device/DeviceInfo/ModelNumber", "x")


@pytest.mark.parametrize("request_error", ["XMO_REQUEST_ACTION_ERR", "XMO_LOGIN_RETRY_ERR"])
@pytest.mark.asyncio
async def test_login_raises_login_retry_error(mock_session_factory, request_error):
    """A locked login raises LoginRetryErrorException, whether reported per action or per request."""
    client = _md5_client(mock_session_factory([_reply(request_error, ["XMO_LOGIN_RETRY_ERR"])]))

    with pytest.raises(LoginRetryErrorException):
        await client.login()


@pytest.mark.asyncio
async def test_get_device_info_fallback_requires_mac_address(
    mock_session_factory,
    login_success_response,
    xpath_unknown_path_error_response,
    device_info_fallback_partial_response,
):
    """Missing optional attributes are tolerated, but the MAC address is not."""
    fallback_response = deepcopy(device_info_fallback_partial_response)
    fallback_response["reply"]["actions"][0]["error"] = {"code": 16777221, "description": "XMO_UNKNOWN_PATH_ERR"}
    fallback_response["reply"]["actions"][0]["callbacks"] = []
    client = _md5_client(mock_session_factory([login_success_response, xpath_unknown_path_error_response, fallback_response]))
    await client.login()

    with pytest.raises(UnknownPathException):
        await client.get_device_info()


@pytest.mark.parametrize("call", ["reboot", "run_speed_test"])
@pytest.mark.asyncio
async def test_non_getter_actions_raise_action_errors(mock_session_factory, call):
    """Reboot and speed test surface action-level errors instead of returning them."""
    client = _md5_client(mock_session_factory([_reply("XMO_REQUEST_ACTION_ERR", ["XMO_AUTHENTICATION_ERR"])]))

    with pytest.raises(AuthenticationException):
        await getattr(client, call)()


@pytest.mark.asyncio
async def test_get_logs_names_the_download_file(mock_session_factory):
    """get_logs passes FileName like the vendor GUI; F@st 5670 firmware crashed and rebooted on empty parameters."""
    uri_response = {
        "reply": {
            "error": {"description": "XMO_REQUEST_NO_ERR"},
            "actions": [{"error": {"description": "XMO_NO_ERR"}, "callbacks": [{"parameters": {"uri": "/download/abc/log"}}]}],
        }
    }
    mock_session = mock_session_factory([uri_response])
    mock_session.get = AsyncMock(return_value=MagicMock(text=AsyncMock(return_value="11.11.2026 22:09:14 WRN PPPOE 0 terminated")))
    client = SagemcomClient("192.168.1.1", "admin", "admin", EncryptionMethod.SHA512, session=mock_session)

    logs = await client.get_logs()

    request = json.loads(mock_session.post.call_args.kwargs["data"]["req"])["request"]
    assert request["actions"][0]["parameters"] == {"FileName": "log"}
    mock_session.get.assert_awaited_once_with("http://192.168.1.1/download/abc/log")
    assert logs == "11.11.2026 22:09:14 WRN PPPOE 0 terminated"


@pytest.mark.asyncio
async def test_speed_test_results_empty_history(mock_session_factory, xpath_value_response):
    """A router that never ran a speed test (F@st 5670) reports a history of empty strings, not a missing one."""
    response = deepcopy(xpath_value_response)
    empty_history = {
        "Index": 0,
        "Timestamp": "",
        "SelectedServerAddress": "",
        "BlockTraffic": "",
        "Latency": "",
        "Upload": "",
        "Download": "",
    }
    response["reply"]["actions"][0]["callbacks"][0]["parameters"]["value"] = {"SpeedTest": {"History": empty_history}}
    client = SagemcomClient("192.168.1.1", "admin", "admin", EncryptionMethod.SHA512, session=mock_session_factory([response]))

    assert await client.get_speed_test_results() == []
