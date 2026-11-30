"""Header Authentication provider.

Allow access to users based on a header set by a reverse-proxy.
"""
import logging
from ipaddress import ip_address
from typing import Any, Dict, List, Optional, cast

from aiohttp.web import Request
from homeassistant.auth.models import Credentials, User, UserMeta
from homeassistant.auth.providers import AUTH_PROVIDERS, AuthProvider, LoginFlow
from homeassistant.auth.providers.trusted_networks import (
    InvalidAuthError,
    InvalidUserError,
    IPAddress,
)
from homeassistant.core import callback
from homeassistant.helpers.http import current_request

CONF_USERNAME_HEADER = "username_header"
CONF_ALLOW_BYPASS_LOGIN = "allow_bypass_login"
CONF_DEBUG = "debug"
_LOGGER = logging.getLogger(__name__)


@AUTH_PROVIDERS.register("header")
class HeaderAuthProvider(AuthProvider):
    """Header Authentication Provider.

    Allow access to users based on a header set by a reverse-proxy.
    """

    DEFAULT_TITLE = "Header Authentication"

    @property
    def type(self) -> str:
        return "auth_header"

    @property
    def support_mfa(self) -> bool:
        """Header Authentication Provider does not support MFA."""
        return False

    async def async_login_flow(self, context: Optional[Dict]) -> LoginFlow:
        """Return a flow to login."""
        header_name = self.config[CONF_USERNAME_HEADER]
        request = current_request.get()
        if request is None:
            _LOGGER.warning("Login flow started outside an HTTP request, returning empty flow")
            return HeaderLoginFlow(
                self, None, [], None, self.config[CONF_ALLOW_BYPASS_LOGIN]
            )
        if self.config[CONF_DEBUG]:
            _LOGGER.debug(request.headers)
        conn_ip_address = get_actual_ip(request)
        _LOGGER.debug("Got actual IP %s", conn_ip_address)
        if header_name not in request.headers:
            _LOGGER.info("No header set, returning empty flow")
            return HeaderLoginFlow(
                self,
                None,
                [],
                conn_ip_address,
                self.config[CONF_ALLOW_BYPASS_LOGIN],
            )
        remote_user = request.headers[header_name].casefold()
        # Translate username to id
        users = await self.store.async_get_users()
        available_users = [
            user for user in users if not user.system_generated and user.is_active
        ]
        return HeaderLoginFlow(
            self,
            remote_user,
            available_users,
            conn_ip_address,
            self.config[CONF_ALLOW_BYPASS_LOGIN],
        )

    async def async_user_meta_for_credentials(
        self, credentials: Credentials
    ) -> UserMeta:
        """Return extra user metadata for credentials.

        Trusted network auth provider should never create new user.
        """
        raise NotImplementedError

    async def async_get_or_create_credentials(
        self, flow_result: Dict[str, str]
    ) -> Credentials:
        """Get credentials based on the flow result."""
        user_id = flow_result["user"]

        users = await self.store.async_get_users()
        for user in users:
            if not user.system_generated and user.is_active and user.id == user_id:
                for credential in await self.async_credentials():
                    if credential.data["user_id"] == user_id:
                        return credential
                cred = self.async_create_credentials({"user_id": user_id})
                await self.store.async_link_user(user, cred)
                return cred

        # We only allow login as exist user
        raise InvalidUserError

    @callback
    def async_validate_access(self, ip_addr: IPAddress) -> None:
        """Make sure the access is from trusted_proxies.

        Raise InvalidAuthError if not.
        Raise InvalidAuthError if trusted_proxies is not configured.
        """
        if ip_addr is None:
            raise InvalidAuthError("No connection IP address")

        if not self.hass.http.trusted_proxies:
            _LOGGER.warning("trusted_proxies is not configured")
            raise InvalidAuthError("trusted_proxies is not configured")

        if not any(
            ip_addr in trusted_network
            for trusted_network in self.hass.http.trusted_proxies
        ):
            _LOGGER.warning("Remote IP not in trusted proxies: %s", ip_addr)
            raise InvalidAuthError("Not in trusted_proxies")


def get_actual_ip(request: Request) -> IPAddress | None:
    """Get the address of the peer that sent the request.

    request.remote is the X-Forwarded-For client once HA has accepted the
    request from a trusted proxy, so it can't tell us the proxy itself.
    """
    peername = request._transport_peername
    if isinstance(peername, (list, tuple)):
        peername = peername[0]
    try:
        return ip_address(peername)
    except ValueError:
        return None


class HeaderLoginFlow(LoginFlow):
    """Handler for the login flow."""

    def __init__(
        self,
        auth_provider: HeaderAuthProvider,
        remote_user: str,
        available_users: List[User],
        ip_address: IPAddress,
        allow_bypass_login: bool,
    ) -> None:
        """Initialize the login flow."""
        super().__init__(auth_provider)
        self._available_users = available_users
        self._remote_user = remote_user
        self._ip_address = ip_address
        self._allow_bypass_login = allow_bypass_login

    async def async_step_init(self, user_input=None) -> Dict[str, Any]:
        """Handle the step of the form."""

        if user_input is not None or self._allow_bypass_login:
            try:
                _LOGGER.debug("Validating access for IP: %s", self._ip_address)
                cast(HeaderAuthProvider, self._auth_provider).async_validate_access(
                    self._ip_address
                )
            except InvalidAuthError as exc:
                _LOGGER.debug("Invalid auth: %s", exc)
                return self.async_abort(reason="not_allowed")
            
            for user in self._available_users:
                _LOGGER.debug("Checking user: %s", user.name)
                for cred in user.credentials:
                    if "username" in cred.data:
                        _LOGGER.debug("Found username in credentials: %s", cred.data["username"])
                        if cred.data["username"] == self._remote_user:
                            _LOGGER.debug("Username match found, finishing login flow")
                            return await self.async_finish({"user": user.id})
                if user.name == self._remote_user:
                    _LOGGER.debug("User name match found, finishing login flow")
                    return await self.async_finish({"user": user.id})

            _LOGGER.debug("No matching user found")
            return self.async_abort(reason="not_allowed")
        
        _LOGGER.debug("Showing login form with remote_user: %s", self._remote_user)
        return self.async_show_form(
            step_id="init",
            data_schema=None,
        )
