"""Client to communicate with Sagemcom F@st internal APIs."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import random
import urllib.parse
from collections.abc import Mapping
from types import TracebackType
from typing import Any

import backoff
import humps
from aiohttp import (
    ClientConnectorError,
    ClientOSError,
    ClientSession,
    ClientTimeout,
    ContentTypeError,
    CookieJar,
    ServerDisconnectedError,
    TCPConnector,
)

from .action_error_exception_handler import ActionErrorHandler
from .const import (
    API_ENDPOINT,
    DEFAULT_TIMEOUT,
    DEFAULT_USER_AGENT,
    UINT_MAX,
    XMO_INVALID_SESSION_ERR,
    XMO_REQUEST_NO_ERR,
)
from .enums import ApiMode, EncryptionMethod
from .exceptions import (
    AuthenticationException,
    BadRequestException,
    BaseSagemcomException,
    InvalidSessionException,
    LoginConnectionException,
    LoginRetryErrorException,
    LoginTimeoutException,
    UnauthorizedException,
    UnknownException,
    UnknownPathException,
    UnsupportedHostException,
)
from .models import Device, DeviceInfo, PortMapping, SpeedTestResult


async def retry_login(invocation: Mapping[str, Any]) -> None:
    """Retry login via backoff if an exception occurs."""
    await invocation["args"][0].login()


# pylint: disable=too-many-instance-attributes
class SagemcomClient:
    """Client to communicate with the Sagemcom API."""

    _auth_key: str | None

    # pylint: disable=too-many-arguments
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        authentication_method: EncryptionMethod | None = None,
        session: ClientSession | None = None,
        ssl: bool | None = False,
        verify_ssl: bool | None = True,
        api_mode: ApiMode | str = ApiMode.AUTO,
    ):
        """Create a SagemCom client.

        :param host: the host of your Sagemcom router
        :param username: the username for your Sagemcom router
        :param password: the password for your Sagemcom router
        :param authentication_method: the auth method of your Sagemcom router
        :param session: use a custom session, for example to configure the timeout
        :param api_mode: one of auto, legacy or rest
        """
        self.host = host
        self.username = username
        self.authentication_method = authentication_method
        self.api_mode = ApiMode(api_mode)
        self._active_api_mode: ApiMode = self.api_mode if self.api_mode != ApiMode.AUTO else ApiMode.LEGACY
        self.password = password
        self._current_nonce = None
        self._password_hash = self.__generate_hash(password)
        self.protocol = "https" if ssl else "http"

        self._server_nonce = ""
        self._session_id = 0
        self._request_id = -1

        self._session_owned = session is None
        self._verify_ssl = verify_ssl if verify_ssl is not None else True
        self._session_allows_ip_cookies = self.api_mode == ApiMode.REST
        self.session = session or self.__create_session(allow_ip_cookies=self._session_allows_ip_cookies)

    def __create_session(self, allow_ip_cookies: bool) -> ClientSession:
        """Create a library-owned session for the selected API's cookie policy."""
        return ClientSession(
            headers={"User-Agent": f"{DEFAULT_USER_AGENT}"},
            timeout=ClientTimeout(DEFAULT_TIMEOUT),
            cookie_jar=CookieJar(unsafe=allow_ip_cookies),
            connector=TCPConnector(verify_ssl=self._verify_ssl),
        )

    async def __switch_api_mode(self, api_mode: ApiMode) -> None:
        """Select the active API and match a library-owned session's cookie policy to it.

        REST firmware sets its session cookie on the IP host, which needs an unsafe cookie jar,
        but legacy firmware breaks when that jar is used. Caller-provided sessions are never replaced.
        """
        self._active_api_mode = api_mode
        allow_ip_cookies = api_mode == ApiMode.REST
        if not self._session_owned or self._session_allows_ip_cookies == allow_ip_cookies:
            return

        await self.session.close()
        self.session = self.__create_session(allow_ip_cookies=allow_ip_cookies)
        self._session_allows_ip_cookies = allow_ip_cookies

    @property
    def active_api_mode(self) -> ApiMode:
        """Return the API mode that is currently active."""
        return self._active_api_mode

    async def __aenter__(self) -> SagemcomClient:
        """TODO."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close session on exit."""
        await self.close()

    async def close(self) -> None:
        """Close the websession."""
        await self.session.close()

    def __generate_nonce(self, upper_limit=500000):
        """Generate pseudo random number (nonce) to avoid replay attacks."""
        self._current_nonce = math.floor(random.randrange(0, upper_limit))  # noqa: S311 — router protocol requires this nonce

    def __generate_request_id(self):
        """Generate sequential request ID."""
        self._request_id += 1

    def __generate_md5_nonce_hash(self):
        """Build MD5 with nonce hash token. UINT_MAX is hardcoded in the firmware."""

        def md5(input_string):
            return hashlib.md5(input_string.encode()).hexdigest()  # noqa: S324 — MD5 required by router firmware

        n = self.__generate_nonce(UINT_MAX) if self._current_nonce is None else self._current_nonce
        f = 0
        l_nonce = ""
        ha1 = md5(self.username + ":" + l_nonce + ":" + md5(self.password))

        return md5(ha1 + ":" + str(f) + ":" + str(n) + ":JSON:/cgi/json-req")

    def __generate_hash(self, value, authentication_method=None):
        """Hash value with selected encryption method and return HEX value."""
        auth_method = authentication_method or self.authentication_method

        bytes_object = bytes(value, encoding="utf-8")

        if auth_method == EncryptionMethod.MD5:
            return hashlib.md5(bytes_object).hexdigest()  # noqa: S324 — MD5 required by router firmware

        if auth_method == EncryptionMethod.SHA512:
            return hashlib.sha512(bytes_object).hexdigest()

        if auth_method == EncryptionMethod.MD5_NONCE:
            return self.__generate_md5_nonce_hash()

        return value

    def __get_credential_hash(self):
        """Build credential hash."""
        return self.__generate_hash(self.username + ":" + self._server_nonce + ":" + self._password_hash)

    def __generate_auth_key(self):
        """Build auth key."""
        credential_hash = self.__get_credential_hash()
        auth_string = f"{credential_hash}:{self._request_id}:{self._current_nonce}:JSON:{API_ENDPOINT}"
        self._auth_key = self.__generate_hash(auth_string)

    def __get_response_error(self, response):
        """Retrieve response error from result."""
        try:
            value = response["reply"]["error"]
        except KeyError:
            value = None

        return value

    def __get_response(self, response, index=0):
        """Retrieve response from result."""
        try:
            value = response["reply"]["actions"][index]["callbacks"][0]["parameters"]
        except KeyError:
            value = None

        return value

    def __get_response_value(self, response, index=0):
        """Retrieve response value from value."""
        try:
            value = self.__get_response(response, index)["value"]
        except KeyError:
            value = None
        except IndexError:
            value = None

        # Rewrite keys to snake_case. A plain value (string, boolean, number) is returned as the router sent it.
        if isinstance(value, (dict, list)):
            value = humps.decamelize(value)

        return value

    @backoff.on_exception(
        backoff.expo,
        (ClientConnectorError, ClientOSError, ServerDisconnectedError),
        max_tries=5,
    )
    async def __post(self, url, actions, priority):
        """Post a request that is safe to repeat, retrying on connection errors."""
        return await self.__send(url, self.__build_request(actions, priority))

    @backoff.on_exception(
        backoff.expo,
        ClientConnectorError,
        max_tries=5,
    )
    async def __post_once(self, url, actions, priority):
        """Post a request that must not run twice, retrying only when the connection could not be opened.

        A dropped connection after sending may mean the router already executed the action (e.g. a reboot).
        """
        return await self.__send(url, self.__build_request(actions, priority))

    def __build_request(self, actions, priority):
        """Build the signed form data for one attempt.

        Each attempt gets its own request ID, as the vendor GUI does: a router that already handled
        a request whose reply was lost rejects a resend of the same ID with XMO_REQUEST_ID_ERR.
        """
        self.__generate_request_id()
        self.__generate_nonce()
        self.__generate_auth_key()

        payload = {
            "request": {
                "id": self._request_id,
                "session-id": int(self._session_id),
                "priority": priority,
                "actions": actions,
                "cnonce": self._current_nonce,
                "auth-key": self._auth_key,
            }
        }

        return {"req": json.dumps(payload, separators=(",", ":"))}

    # pylint: disable=too-many-branches
    async def __send(self, url, data):
        async with self.session.post(url, data=data) as response:
            if response.status == 400:
                result = await response.text()
                raise BadRequestException(result)

            if response.status == 404:
                result = await response.text()
                raise UnsupportedHostException(result)

            if response.status != 200:
                result = await response.text()
                raise UnknownException(result)

            try:
                result = await response.json()
            except UnicodeDecodeError:
                # Some router firmware emits otherwise valid JSON containing non-UTF-8 bytes.
                result = json.loads((await response.read()).decode("utf-8", errors="replace"))
            error = self.__get_response_error(result)

            # No errors
            if error["description"] == XMO_REQUEST_NO_ERR or error["description"] == "Ok":
                return result

            if error["description"] == XMO_INVALID_SESSION_ERR:
                self._session_id = 0
                self._server_nonce = ""
                self._request_id = -1
                raise InvalidSessionException(error)

            return result

    async def __api_request_async(self, actions, priority=False, idempotent=True, ignore_unknown_paths=False):
        """Build request to the internal JSON-req API.

        :param idempotent: set to False for actions that must not be resent after a dropped connection
        :param ignore_unknown_paths: do not raise for actions whose path does not exist
        """
        api_host = f"{self.protocol}://{self.host}{API_ENDPOINT}"

        try:
            post = self.__post if idempotent else self.__post_once
            result = await post(api_host, actions, priority)
        except (
            ClientConnectorError,
            ClientOSError,
            ServerDisconnectedError,
        ) as exception:
            raise ConnectionError(str(exception)) from exception

        ActionErrorHandler.throw_if_error(result, ignore_unknown_paths=ignore_unknown_paths)
        return result

    async def __legacy_login(self):
        """Login to the legacy JSON-REQ API."""
        actions = {
            "id": 0,
            "method": "logIn",
            "parameters": {
                "user": self.username,
                "persistent": True,
                "session-options": {
                    "nss": [{"name": "gtw", "uri": "http://sagemcom.com/gateway-data"}],
                    "language": "ident",
                    "context-flags": {"get-content-name": True, "local-time": True},
                    "capability-depth": 2,
                    "capability-flags": {
                        "name": True,
                        "default-value": False,
                        "restriction": True,
                        "description": False,
                    },
                    "time-format": "ISO_8601",
                    "write-only-string": "_XMO_WRITE_ONLY_",
                    "undefined-write-only-string": "_XMO_UNDEFINED_WRITE_ONLY_",
                },
            },
        }

        try:
            response = await self.__api_request_async([actions], True)
        except TimeoutError as exception:
            raise LoginTimeoutException(
                "Login request timed-out. This could be caused by using the wrong encryption method, or using a (non) SSL connection."
            ) from exception
        except (ClientConnectorError, ClientOSError) as exception:
            raise LoginConnectionException("Unable to connect to the device. Please check the host address.") from exception

        data = self.__get_response(response)

        if data["id"] is not None and data["nonce"] is not None:
            self._session_id = data["id"]
            self._server_nonce = data["nonce"]
            return True

        raise UnauthorizedException(data)

    @backoff.on_exception(
        backoff.expo,
        (ClientConnectorError, ClientOSError, ServerDisconnectedError),
        max_tries=5,
    )
    async def __rest_request(self, method: str, endpoint: str, data: dict[str, Any] | None = None):
        """Call the REST API using form-encoded payloads."""
        url = f"{self.protocol}://{self.host}{endpoint}"
        method = method.upper()
        request_kwargs: dict[str, Any] = {}
        if method in ("GET", "HEAD"):
            request_kwargs["params"] = data or {}
        elif method in ("POST", "PUT", "PATCH"):
            request_kwargs["data"] = data or {}

        async with self.session.request(method, url, **request_kwargs) as response:
            if response.status in (200, 204):
                if response.status == 204:
                    return None
                try:
                    return await response.json()
                except (json.JSONDecodeError, ContentTypeError):
                    return await response.text()

            result = await response.text()
            if response.status in (401, 403):
                raise UnauthorizedException(result)

            if response.status == 404:
                raise UnsupportedHostException(result)

            if response.status == 400:
                raise BadRequestException(result)

            raise UnknownException(result)

    async def __rest_login(self):
        """Login to routers exposing the newer REST API."""
        try:
            await self.__rest_request(
                "POST",
                "/api/v1/login",
                data={"login": self.username, "password": self.password},
            )
        except UnauthorizedException as exception:
            raise AuthenticationException(str(exception)) from exception
        return True

    async def __fallback_to_rest_login(self, legacy_exception: Exception):
        """Login over REST after legacy failed, restoring legacy state when REST fails too."""
        await self.__switch_api_mode(ApiMode.REST)
        try:
            return await self.__rest_login()
        except AuthenticationException:
            await self.__switch_api_mode(ApiMode.LEGACY)
            raise
        except Exception as rest_exception:
            await self.__switch_api_mode(ApiMode.LEGACY)
            # Without a REST endpoint this is a legacy router, so keep the error legacy users always got.
            raise legacy_exception from rest_exception

    @staticmethod
    def __first_value(data: dict[str, Any], *keys: str) -> Any:
        """Return the first non-None value from data for the given keys."""
        for key in keys:
            if key in data and data[key] is not None:
                return data[key]
        return None

    @staticmethod
    def __to_bool(value: Any, default: bool = True) -> bool:
        """Convert mixed payload boolean values to bool."""
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on", "up")
        return default

    def __build_rest_device(self, entry: dict[str, Any], interface_type: str | None) -> Device:
        """Map a REST host entry to Device."""
        detected_interface = self.__first_value(
            entry,
            "interface_type",
            "interfaceType",
            "interface",
            "connectionType",
            "connection_type",
            "type",
        )
        if interface_type is None and isinstance(detected_interface, str):
            normalized = detected_interface.lower()
            if "wifi" in normalized or "wireless" in normalized or "wlan" in normalized:
                interface_type = "wifi"
            elif "ethernet" in normalized or "eth" in normalized or "lan" in normalized:
                interface_type = "ethernet"
            else:
                interface_type = detected_interface

        return Device(
            uid=self.__first_value(entry, "id", "uid"),
            phys_address=self.__first_value(entry, "macAddress", "mac_address", "phys_address"),
            ip_address=self.__first_value(entry, "ipAddress", "ip_address"),
            host_name=self.__first_value(entry, "hostname", "host_name", "name"),
            user_host_name=self.__first_value(entry, "friendlyname", "friendly_name", "user_host_name"),
            active=self.__to_bool(self.__first_value(entry, "active", "isActive"), True),
            interface_type=interface_type,
            detected_device_type=self.__first_value(entry, "devicetype", "deviceType", "detected_device_type"),
        )

    def __extract_rest_home_hosts(self, data: Any) -> list[Device] | None:
        """Parse /api/v1/home hosts payload, returning None when it carries no host lists."""
        home = data[0] if isinstance(data, list) and data else data
        if not isinstance(home, dict):
            return None

        host_lists = [
            (entries, interface_type)
            for key, interface_type in (
                ("wirelessListDevice", "wifi"),
                ("ethernetListDevice", "ethernet"),
            )
            if isinstance(entries := home.get(key), list)
        ]
        if not host_lists:
            return None

        return [
            self.__build_rest_device(entry, interface_type)
            for entries, interface_type in host_lists
            for entry in entries
            if isinstance(entry, dict)
        ]

    def __extract_rest_hosts(self, data: Any) -> list[Device]:
        """Parse /api/v1/hosts payload."""
        hosts: list[dict[str, Any]]
        if isinstance(data, list):
            hosts = [entry for entry in data if isinstance(entry, dict)]
        elif isinstance(data, dict):
            raw_hosts = self.__first_value(
                data,
                "hosts",
                "Hosts",
                "list",
                "listDevice",
                "list_device",
                "devices",
            )
            if not isinstance(raw_hosts, list):
                raise UnknownException("Invalid response from /api/v1/hosts")
            hosts = [entry for entry in raw_hosts if isinstance(entry, dict)]
        else:
            raise UnknownException("Invalid response from /api/v1/hosts")

        return [self.__build_rest_device(entry, None) for entry in hosts]

    @staticmethod
    def __is_unsupported_rest_endpoint(exception: Exception, endpoint: str) -> bool:
        """Recognize responses that explicitly reject a REST endpoint."""
        if isinstance(exception, UnsupportedHostException):
            return True
        if not isinstance(exception, BadRequestException):
            return False

        try:
            payload = json.loads(str(exception))
        except (json.JSONDecodeError, TypeError):
            return False

        details = payload.get("exception") if isinstance(payload, dict) else None
        return isinstance(details, dict) and details.get("domain") == endpoint

    def __should_fallback_to_rest(self, exception: Exception) -> bool:
        """Return True when legacy API failure indicates a REST-only router."""
        if isinstance(exception, UnsupportedHostException):
            return True

        if isinstance(exception, (UnknownException, BadRequestException)):
            content = str(exception).lower()
            return "service unavailable" in content or "<html" in content

        return False

    async def login(self):
        """Login to the router using configured API mode."""
        if self.api_mode == ApiMode.REST:
            await self.__switch_api_mode(ApiMode.REST)
            return await self.__rest_login()

        if self.api_mode == ApiMode.LEGACY:
            self._active_api_mode = ApiMode.LEGACY
            return await self.__legacy_login()

        # Auto-detect mode: try legacy first, then fall back to REST for newer firmwares.
        try:
            self._active_api_mode = ApiMode.LEGACY
            return await self.__legacy_login()
        except Exception as exception:  # pylint: disable=broad-except
            if not self.__should_fallback_to_rest(exception):
                raise

            return await self.__fallback_to_rest_login(exception)

    async def logout(self):
        """Log out of the Sagemcom F@st device."""
        if self._active_api_mode == ApiMode.REST:
            await self.__rest_request("POST", "/api/v1/logout", data={"_": ""})
        else:
            actions = {"id": 0, "method": "logOut"}
            # A logout that is resent after its reply was lost finds the session already closed.
            with contextlib.suppress(InvalidSessionException):
                await self.__api_request_async([actions], False)

        self._session_id = -1
        self._server_nonce = ""
        self._request_id = -1

    def __ensure_legacy_api(self):
        """Raise when a method is only available on legacy JSON-REQ API."""
        if self._active_api_mode == ApiMode.REST:
            raise NotImplementedError(
                "This method is not available with REST API mode. Use helper methods supported for REST firmware instead."
            )

    async def get_encryption_method(self) -> EncryptionMethod | None:
        """Determine which encryption method to use for authentication and set it directly.

        Returns EncryptionMethod.NONE for REST firmware and None when no legacy method matches.

        :raises LoginRetryErrorException: the router has locked logins after too many attempts.
            Probing further would only extend the lock, so detection stops here.
        """
        if self.api_mode == ApiMode.REST:
            return EncryptionMethod.NONE

        # SHA512 goes before MD5_NONCE: it is far more common, and every rejected login counts towards the router's login lock.
        for encryption_method in (EncryptionMethod.MD5, EncryptionMethod.SHA512, EncryptionMethod.MD5_NONCE):
            try:
                self.authentication_method = encryption_method
                self._password_hash = self.__generate_hash(self.password, encryption_method)

                if self.api_mode == ApiMode.AUTO:
                    self._active_api_mode = ApiMode.LEGACY
                    await self.__legacy_login()
                else:
                    await self.login()

                # Firmware that allows a single session (F@st 5670) rejects the caller's login while this one is open.
                with contextlib.suppress(BaseSagemcomException, ConnectionError, TimeoutError):
                    await self.logout()

                self._server_nonce = ""
                self._session_id = 0
                self._request_id = -1

                return encryption_method
            except (
                LoginTimeoutException,
                AuthenticationException,
            ):
                pass
            except Exception as exception:
                if self.api_mode != ApiMode.AUTO or not self.__should_fallback_to_rest(exception):
                    raise

                await self.__fallback_to_rest_login(exception)
                self.authentication_method = EncryptionMethod.NONE
                self._password_hash = self.__generate_hash(self.password, EncryptionMethod.NONE)
                with contextlib.suppress(BaseSagemcomException):
                    await self.logout()

                return EncryptionMethod.NONE

        return None

    async def get_value_by_xpath(self, xpath: str, options: dict | None = None, ignore_unknown_paths: bool = False) -> Any:
        """Retrieve raw value from router using XPath.

        :param xpath: path expression
        :param options: optional options
        :param ignore_unknown_paths: return None instead of raising UnknownPathException
            when the path does not exist; other errors are still raised
        """
        result = await self.get_values_by_xpaths({"value": xpath}, options, ignore_unknown_paths)
        return result["value"]

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def get_values_by_xpaths(self, xpaths: dict[str, str], options: dict | None = None, ignore_unknown_paths: bool = False) -> dict:
        """Retrieve raw values from router using XPath.

        :param xpaths: Dict of key to xpath expression
        :param options: optional options
        :param ignore_unknown_paths: return None for each path that does not exist instead
            of raising UnknownPathException; other errors are still raised
        """
        self.__ensure_legacy_api()

        actions = [
            {
                "id": i,
                "method": "getValue",
                "xpath": urllib.parse.quote(xpath, "/=[]'@\""),
                "options": options if options else {},
            }
            for i, xpath in enumerate(xpaths.values())
        ]

        response = await self.__api_request_async(actions, False, ignore_unknown_paths=ignore_unknown_paths)
        values = [self.__get_response_value(response, i) for i in range(len(xpaths))]
        data = dict(zip(xpaths.keys(), values, strict=True))

        return data

    async def set_value_by_xpath(self, xpath: str, value: str, options: dict | None = None) -> dict:
        """Set value using XPath.

        :param xpath: path expression
        :param value: value
        :param options: optional options
        """
        return await self.set_values_by_xpaths({xpath: value}, options)

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def set_values_by_xpaths(self, xpaths: dict[str, str], options: dict | None = None) -> dict:
        """Set multiple values using XPath.

        :param xpaths: Dict of xpath expression to value
        :param options: optional options
        """
        self.__ensure_legacy_api()

        actions = [
            {
                "id": i,
                "method": "setValue",
                "xpath": urllib.parse.quote(xpath, "/=[]'@\""),
                "parameters": {"value": str(value)},
                "options": options if options else {},
            }
            for i, (xpath, value) in enumerate(xpaths.items())
        ]

        response = await self.__api_request_async(actions, False)
        return response

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def get_device_info(self) -> DeviceInfo:
        """Retrieve information about Sagemcom F@st device."""
        if self._active_api_mode == ApiMode.REST:
            data = await self.__rest_request("GET", "/api/v1/device")
            if not isinstance(data, list) or not data or not isinstance(data[0], dict):
                raise UnknownException("Invalid response from /api/v1/device")

            device = data[0].get("device")
            if not isinstance(device, dict):
                raise UnknownException("Invalid response from /api/v1/device")

            running = device.get("running")
            software_version = running.get("version") if isinstance(running, dict) else None
            return DeviceInfo(
                mac_address=device.get("wan_mac_address"),
                serial_number=device.get("serialnumber"),
                model_name=device.get("modelname"),
                model_number=device.get("modelname"),
                product_class=device.get("modelname"),
                software_version=software_version,
                hardware_version=device.get("hardware_version"),
                manufacturer="Sagemcom",
                up_time=device.get("uptime"),
                first_use_date=device.get("firstusedate"),
                reboot_count=device.get("numberofboots"),
            )

        try:
            data = await self.get_value_by_xpath("Device/DeviceInfo")
            return DeviceInfo(**data["device_info"])
        except UnknownPathException:
            data = await self.get_values_by_xpaths(
                {
                    "mac_address": "Device/DeviceInfo/MACAddress",
                    "model_name": "Device/DeviceInfo/ModelNumber",
                    "model_number": "Device/DeviceInfo/ProductClass",
                    "product_class": "Device/DeviceInfo/ProductClass",
                    "serial_number": "Device/DeviceInfo/SerialNumber",
                    "software_version": "Device/DeviceInfo/SoftwareVersion",
                },
                # Some firmware (e.g. TalkTalk F5364) lacks optional leaves such as ModelNumber.
                ignore_unknown_paths=True,
            )
            data["manufacturer"] = "Sagemcom"

        # The MAC is the gateway's identity (DeviceInfo.id), so it cannot be optional.
        if data["mac_address"] is None:
            raise UnknownPathException("Device/DeviceInfo/MACAddress is not available")

        return DeviceInfo(**data)

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def get_hosts(self, only_active: bool | None = False) -> list[Device]:
        """Retrieve hosts connected to Sagemcom F@st device."""
        if self._active_api_mode == ApiMode.REST:
            home_endpoint = "/api/v1/home"
            devices: list[Device] | None = None
            try:
                home_data = await self.__rest_request("GET", home_endpoint)
            except (BadRequestException, UnsupportedHostException) as exception:
                if not self.__is_unsupported_rest_endpoint(exception, home_endpoint):
                    raise
            else:
                devices = self.__extract_rest_home_hosts(home_data)

            if devices is None:
                hosts_data = await self.__rest_request("GET", "/api/v1/hosts")
                devices = self.__extract_rest_hosts(hosts_data)

            if only_active:
                return [device for device in devices if device.active is True]

            return devices

        data = await self.get_value_by_xpath("Device/Hosts/Hosts", options={"capability-flags": {"interface": True}})
        devices = [Device(**d) for d in data]

        if only_active:
            active_devices = [d for d in devices if d.active is True]
            return active_devices

        return devices

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def get_port_mappings(self) -> list[PortMapping]:
        """Retrieve configured Port Mappings on Sagemcom F@st device."""
        self.__ensure_legacy_api()
        data = await self.get_value_by_xpath("Device/NAT/PortMappings")
        port_mappings = [PortMapping(**p) for p in data]

        return port_mappings

    @backoff.on_exception(
        backoff.expo,
        (
            AuthenticationException,
            LoginRetryErrorException,
            LoginTimeoutException,
            InvalidSessionException,
        ),
        max_tries=2,
        on_backoff=retry_login,
    )
    async def get_logs(self) -> str:
        """Retrieve system logs from Sagemcom F@st device."""
        actions = {
            "id": 0,
            "method": "getVendorLogDownloadURI",
            "xpath": urllib.parse.quote("Device/DeviceInfo/VendorLogFiles/VendorLogFile[@uid='1']"),
            # The vendor GUI always names the download. F@st 5670 firmware crashed and rebooted on empty parameters.
            "parameters": {"FileName": "log"},
        }

        response = await self.__api_request_async([actions], False)
        log_path = response["reply"]["actions"][0]["callbacks"][0]["parameters"]["uri"]

        log_uri = f"{self.protocol}://{self.host}{log_path}"
        log_response = await self.session.get(log_uri)

        return await log_response.text()

    async def reboot(self):
        """Reboot Sagemcom F@st device."""
        if self._active_api_mode == ApiMode.REST:
            return await self.__rest_request("POST", "/api/v1/device/reboot")

        action = {
            "id": 0,
            "method": "reboot",
            "xpath": "Device",
            "parameters": {"source": "GUI"},
        }

        response = await self.__api_request_async([action], False, idempotent=False)
        data = self.__get_response_value(response)

        return data

    async def run_speed_test(self, block_traffic: bool = False):
        """Run Speed Test on Sagemcom F@st device."""
        actions = [
            {
                "id": 0,
                "method": "speedTestClient",
                "xpath": "Device/IP/Diagnostics/SpeedTest",
                "parameters": {"BlockTraffic": block_traffic},
            }
        ]
        return await self.__api_request_async(actions, False, idempotent=False)

    async def get_speed_test_results(self) -> list[SpeedTestResult]:
        """Retrieve Speed Test results from Sagemcom F@st device."""
        ret = await self.get_value_by_xpath("Device/IP/Diagnostics/SpeedTest")
        history = ret["speed_test"]["history"]
        # A router that never ran a test reports the history fields as empty strings.
        if history and history["timestamp"]:
            timestamps = (int(k) for k in history["timestamp"].split(","))
            server_address = history["selected_server_address"].split(",")
            block_traffic = history["block_traffic"].split(",")
            latency = history["latency"].split(",")
            upload = (float(k) for k in history["upload"].split(","))
            download = (float(k) for k in history["download"].split(","))
            results = [
                SpeedTestResult(*data) for data in zip(timestamps, server_address, block_traffic, latency, upload, download, strict=True)
            ]
            return results
        return []
