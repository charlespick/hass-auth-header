import logging
import os.path
from typing import OrderedDict

import homeassistant.helpers.config_validation as cv
import voluptuous as vol
from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.core import HomeAssistant

from . import headers

DOMAIN = "auth_header"
_LOGGER = logging.getLogger(__name__)
CONFIG_SCHEMA = vol.Schema(
    {
        DOMAIN: vol.Schema(
            {
                vol.Optional("username_header", default="X-Forwarded-Preferred-Username"): cv.string,
                vol.Optional("allow_bypass_login", default=True): cv.boolean,
                vol.Optional("debug", default=False): cv.boolean,
            }
        )
    },
    extra=vol.ALLOW_EXTRA,
)


async def async_setup(hass: HomeAssistant, config):
    # Load script to store tokens in local storage, else we'll re-auth on every browser refresh.
    await hass.http.async_register_static_paths(
        [StaticPathConfig(
            "/auth_header/store-token.js",
            os.path.join(os.path.dirname(__file__), 'store-token.js'),
            True
            )
        ]
    )

    add_extra_js_url(hass, '/auth_header/store-token.js')

    # Inject Auth-Header provider.
    providers = OrderedDict()
    provider = headers.HeaderAuthProvider(
        hass,
        hass.auth._store,
        config[DOMAIN],
    )
    providers[(provider.type, provider.id)] = provider
    providers.update(hass.auth._providers)
    hass.auth._providers = providers
    _LOGGER.debug("Injected auth_header provider")
    return True
