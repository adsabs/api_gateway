"""Module defining API Gateway services."""

import hashlib
import json
import logging
import math
import os
import re
import secrets
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from functools import wraps
from typing import Callable, Iterator, Optional, Tuple
from urllib.parse import urljoin

import requests
from authlib.integrations.flask_oauth2 import current_token, token_authenticated
from authlib.integrations.sqla_oauth2 import create_bearer_token_validator
from authlib.oauth2.rfc6749 import (
    AuthorizationCodeGrant,
    BaseGrant,
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    RefreshTokenGrant,
    TokenEndpointMixin,
)
from authlib.oauth2.rfc6750 import InsufficientScopeError, InvalidTokenError
from authlib.oauth2.rfc7009 import RevocationEndpoint
from cachelib.serializers import RedisSerializer
from flask import Flask, current_app, g, request
from flask.wrappers import Response
from flask_caching import Cache
from flask_limiter import Limiter
from flask_limiter.extension import LimitDecorator
from flask_limiter.util import get_remote_address
from flask_login import current_user
from flask_security import Security, SQLAlchemyUserDatastore
from itsdangerous import URLSafeTimedSerializer
from kafka import KafkaProducer
from redis import Redis, StrictRedis
from redis.exceptions import ConnectionError, RedisError, TimeoutError
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from werkzeug.datastructures import Headers
from werkzeug.security import gen_salt

from apigateway import cimd, extensions
from apigateway.exceptions import CimdError, NoClientError, NotFoundError, ValidationError
from apigateway.mcp_oauth import (
    ACCESS_TOKEN_SECONDS,
    ACCESS_TOKEN_TYPE,
    CHAIN_SECONDS,
    TOKEN_EXCHANGE_GRANT_TYPE,
    allowed_call,
    hash_secret,
    known_scope,
    mcp_oauth_enabled,
    oauth_reply_headers,
)
from apigateway.models import (
    AnonymousUser,
    McpConsentRequest,
    McpGrant,
    OAuth2Client,
    OAuth2Code,
    OAuth2Token,
    Role,
    User,
)
from apigateway.utils import GatewayResourceProtector, ProxyView


class GatewayService:
    """Base class for initializing a service, setting up logging and config."""

    def __init__(self, name: str, app: Flask = None):
        self._name = name
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask):
        """Initializes the application with this service.

        Args:
            app (Flask): The Flask application to initialize.
        """
        if app is None:
            return

        self._logger = logging.getLogger(f"{app.name}.{self._name}")

        if not hasattr(app, "extensions"):
            app.extensions = {}

        app.extensions[self._name.lower()] = self

        app.__setattr__(self._name.lower(), self)

        self._app = app

    def get_service_config(self, key: str, default: any = None) -> any:
        """Get the value of a configuration setting for this service.
        The name of the service is prepended to the key to form the full configuration key.

        Args:
            key (str): The name of the configuration setting to retrieve.
            default (any, optional): The default value to return if the configuration setting is not found. Defaults to None.

        Returns:
            any: The value of the configuration setting, or the default value if the setting is not found.
        """
        return self._app.config.get(self._name + "_" + key, default)


class AuthService(GatewayService):
    """A class that provides authentication services for the API Gateway."""

    MODALITY_HEADER = "X-Access-Modality"

    def __init__(self, name: str = "AUTH_SERVICE"):
        """Initializes the AuthService.

        Args:
            name (str, optional): The name of the AuthService. Defaults to "AUTH".
        """
        super().__init__(name)
        self.require_oauth = GatewayResourceProtector()

    def init_app(self, app: Flask):
        """Initializes the AuthService with the Flask app.

        Args:
            app (Flask): The Flask app to initialize the AuthService with.
        """
        super().init_app(app)
        bearer_cls = create_bearer_token_validator(extensions.db.session, OAuth2Token)

        class GatewayBearerTokenValidator(bearer_cls):
            def authenticate_token(self, token_string):
                token = super().authenticate_token(token_string)
                # MCP OAuth (card 3.1d): a token with an audience is for scix-mcp only. This
                # is the one validator of every /v1 route, so it is refused everywhere.
                return None if token is not None and token.audience is not None else token

            def validate_token(self, token, scopes, oauth_request):
                # Personal and website tokens (no grant): the route's scopes, as before
                if token is None or token.grant_id is None:
                    return super().validate_token(token, scopes, oauth_request)
                # MCP OAuth phase 4 (cards 4.4, 4.5): an API token from the token exchange,
                # the only kind with a grant that gets here. authlib's expiry check only:
                # the route's scopes are skipped (D3).
                super().validate_token(token, None, oauth_request)
                # Revoke, refresh reuse, password change and user delete delete its row;
                # taking the app off the allowlist does not, so that is checked here
                allowlist = extensions.client_metadata_service.allowlist
                if allowlist.match(token.client.client_id) is None:
                    raise InvalidTokenError(
                        realm=self.realm, extra_attributes=self.extra_attributes
                    )
                # Only the calls scix-mcp makes, each with its scope
                if not allowed_call(request.method, request.path, token.get_scope().split()):
                    raise InsufficientScopeError()

        self.require_oauth.register_token_validator(GatewayBearerTokenValidator())
        self._register_hooks(app)

    def _register_hooks(self, app: Flask):
        """Registers hooks that manipulate the headers of the request.

        Args:
            app (Flask): The Flask application to register the hooks with.
        """

        @app.before_request
        def before_request_hook():
            """Adds the X-api-uid header to the request if the user is authenticated with a session cookie."""
            headers = Headers(request.headers.items())

            # Stop clients from spoofing the identity/modality headers.
            headers.pop(AuthService.MODALITY_HEADER, None)
            headers.pop("X-api-uid", None)

            if current_user.is_authenticated:
                headers.add_header("X-api-uid", current_user.id)

            request.headers = headers

        token_authenticated.connect(self._token_authenticated, weak=False)

    def _token_authenticated(self, sender, token: OAuth2Token = None, **kwargs):
        """Adds the X-api-uid and X-Access-Modality headers for token-authenticated requests."""
        if token is None or not token.user:
            return

        headers = Headers(request.headers.items())
        headers.add_header("X-api-uid", token.user.id)

        # The only differentiator between API and UI clients is the client_name
        client = token.client
        client_name = client.client_name if client is not None else None
        modality = "api" if client_name and "API" in client_name else "ui"

        g.access_modality = modality
        headers[AuthService.MODALITY_HEADER] = modality

        request.headers = headers

    def load_client(self, client_id: str) -> Tuple[OAuth2Client, OAuth2Token]:
        """Loads the OAuth2Client and OAuth2Token for the given client_id.

        Args:
            client_id (str): The ID of the client to load.

        Raises:
            NoClientError: If the client with the given ID is not found.

        Returns:
            Tuple[OAuth2Client, OAuth2Token]: A tuple containing the OAuth2Client and OAuth2Token for the given client_id.
        """
        client = OAuth2Client.query.filter_by(client_id=client_id).first()

        if client is None:
            raise NoClientError(f"Client {client_id} not found")

        token = OAuth2Token.query.filter_by(client_id=client.id).first()

        if token is None or token.is_expired():
            token = self._create_temporary_token(client)
            extensions.db.session.add(token)

        client.last_activity = datetime.now()
        extensions.db.session.add(client)
        extensions.db.session.commit()

        return client, token

    def bootstrap_user(
        self,
        client_name: str = None,
        scope: str = None,
        ratelimit_multiplier: float = 1.0,
        expires: datetime = datetime(2050, 1, 1),
        create_client: bool = False,
        individual_ratelimit_multipliers: dict = None,
    ) -> Tuple[OAuth2Client, OAuth2Token]:
        """Bootstraps a user with an OAuth2Client and OAuth2Token.

        Args:
            client_name (type, optional): The name of the client. Defaults to None.
            scopes (type, optional): The scopes for the client. Defaults to None.
            ratelimit_multiplier (float, optional): The ratelimit factor for the client. Defaults to 1.0.
            expires (type, optional): The expiration date for the token. Defaults to datetime(2050, 1, 1).
            create_client (bool, optional): Whether to create a new client or not. Defaults to False.
            individual_ratelimit_multipliers (dict, optional): A dictionary of individual ratelimit multipliers for specific endpoints. Defaults to None.

        Returns:
            Tuple[OAuth2Client, OAuth2Token]: A tuple containing the OAuth2Client and OAuth2Token for the user.
        """
        if current_user.is_anonymous_bootstrap_user:
            return self.bootstrap_anonymous_user()

        client_name = client_name or self._app.config.get("BOOTSTRAP_CLIENT_NAME", "BB client")

        clients = (
            OAuth2Client.query.filter_by(user_id=current_user.get_id())
            .order_by(OAuth2Client.client_id_issued_at.desc())
            .all()
        )

        # Metadata is a computed property so we need to filter after the query
        client = next((c for c in clients if c.client_name == client_name), None)

        if client is None or create_client:
            self._validate_ratelimit(ratelimit_multiplier)
            self._validate_scopes(scope)

            client = OAuth2Client(
                user_id=current_user.get_id(),
                ratelimit_multiplier=ratelimit_multiplier,
                individual_ratelimit_multipliers=individual_ratelimit_multipliers,
                last_activity=datetime.now(),
            )
            client.set_client_metadata(
                {
                    "client_name": client_name,
                    "description": client_name,
                    "scope": scope or " ".join(self._app.config.get("USER_DEFAULT_SCOPES", "")),
                }
            )

            client.gen_salt()
            extensions.db.session.add(client)
            extensions.db.session.flush()

            token = self._create_user_token(client, expires=expires)
            extensions.db.session.add(token)

            self._logger.info("Created BB client for {email}".format(email=current_user.email))
        else:
            token = OAuth2Token.query.filter_by(
                client_id=client.id,
                user_id=current_user.get_id(),
            ).first()

            if token is None:
                token = self._create_user_token(client, expires=expires)

                extensions.db.session.add(token)
                self._logger.info("Created BB client for {email}".format(email=current_user.email))

            client.last_activity = datetime.now()
            extensions.db.session.add(client)

        extensions.db.session.commit()

        return client, token

    def bootstrap_anonymous_user(self) -> Tuple[OAuth2Client, OAuth2Token]:
        """Bootstraps an anonymous user with an OAuth2Client and OAuth2Token.

        Raises:
            ValidationError: If the current user is not an anonymous bootstrap user.

        Returns:
            Tuple[OAuth2Client, OAuth2Token]: A tuple containing the OAuth2Client and OAuth2Token for the anonymous user.
        """
        if not current_user.is_anonymous_bootstrap_user:
            raise ValidationError("Only anonymous bootstrap user can create temporary tokens")

        client = OAuth2Client(
            user_id=current_user.get_id(),
            last_activity=datetime.now(),
        )

        client.set_client_metadata(
            {
                "client_name": self._app.config.get("BOOTSTRAP_CLIENT_NAME", "BB client"),
                "description": "Anonymous client",
                "scope": " ".join(self._app.config.get("BOOTSTRAP_SCOPES", "")),
            }
        )

        client.gen_salt()
        extensions.db.session.add(client)
        extensions.db.session.flush()

        token = self._create_temporary_token(client)
        extensions.db.session.add(token)
        extensions.db.session.commit()

        return client, token

    def _create_user_token(
        self,
        client: OAuth2Client,
        expires=datetime(2050, 1, 1),
    ) -> OAuth2Token:
        """Creates an OAuth2Token for the given OAuth2Client.

        Args:
            client (OAuth2Client): The OAuth2Client to create the token for.
            expires (type, optional): The expiration date for the token. Defaults to datetime(2050, 1, 1).

        Returns:
            OAuth2Token: The created OAuth2Token.
        """
        salt_length = self._app.config.get("OAUTH2_CLIENT_ID_SALT_LEN", 40)

        token = OAuth2Token(
            token_type="bearer",
            client_id=client.id,
            user_id=client.user_id,
            access_token=gen_salt(salt_length),
            refresh_token=gen_salt(salt_length),
            scope=client.scope,
            expires_in=(expires - datetime.now()).total_seconds(),
        )

        return token

    def _create_temporary_token(self, client: OAuth2Client) -> OAuth2Token:
        """Creates a temporary OAuth2Token for the given OAuth2Client.

        Args:
            client (OAuth2Client): The OAuth2Client to create the token for.

        Raises:
            ValidationError: If the current user is not an anonymous bootstrap user.

        Returns:
            OAuth2Token: The created temporary OAuth2Token.
        """
        if not current_user.is_anonymous_bootstrap_user:
            raise ValidationError("Only bootstrap user can create temporary tokens")

        salt_length = self._app.config.get("OAUTH2_CLIENT_ID_SALT_LEN", 40)
        expires_in: int = self._app.config.get("BOOTSTRAP_TOKEN_EXPIRES", 3600 * 24)

        return OAuth2Token(
            token_type="bearer",
            client_id=client.id,
            user_id=client.user_id,
            access_token=gen_salt(salt_length),
            refresh_token=gen_salt(salt_length),
            scope=client.scope,
            expires_in=expires_in,
        )

    def _validate_ratelimit(self, requested_ratelimit: float):
        """
        Check if the current user has enough capacity to create a new client.

        Args:
            requested_ratelimit (float): The amount of capacity requested for the new client.

        Raises:
            ValidationError: If the current user account does not have enough capacity to create a new client.
        """
        quota = current_user.ratelimit_quota or 2.0
        if quota == -1:
            return

        used_ratelimit = (
            extensions.db.session.query(func.sum(OAuth2Client.ratelimit_multiplier).label("sum"))
            .filter(OAuth2Client.user_id == current_user.get_id())
            .first()[0]
            or 0.0
        )

        if quota - (used_ratelimit + requested_ratelimit) < 0:
            raise ValidationError(
                "The current user account (%s) does not have enough capacity to create a new client. Requested: %s, Available: %s"
                % (current_user.email, requested_ratelimit, quota - used_ratelimit)
            )

    def _validate_scopes(self, scopes: str):
        allowed_scopes = set(current_user.allowed_scopes)

        if "*" in allowed_scopes or scopes is None:
            return

        requested_scopes = set(scopes.split())

        if not allowed_scopes.issuperset(requested_scopes):
            raise ValidationError(
                "The current user account (%s) does not have the requested scopes. Requested: %s, Allowed: %s"
                % (current_user.email, requested_scopes, allowed_scopes)
            )


class ProxyService(GatewayService):
    """A class for registering remote webservices and resources with the Flask application."""

    def __init__(self, name: str = "PROXY_SERVICE"):
        super().__init__(name)

    def register_services(self):
        """Registers all services specified in the configuration file."""
        self.allowed_headers = self.get_service_config("ALLOWED_HEADERS", [])

        services = self.get_service_config("WEBSERVICES", {})
        for url, deploy_path in services.items():
            self.register_service(url, deploy_path)

        self._register_hooks(self._app)

    def _register_hooks(self, app: Flask):
        """Registers hooks that manipulate the response headers.

        Args:
            app (Flask): The Flask app to register hooks for.
        """

        @app.after_request
        def _after_request_hook(response: Response):
            # MCP OAuth endpoints (/oauth/...) keep the headers OAuth requires, decided by path
            # so no single view has to remember it (mcp_oauth.oauth_reply_headers).
            kept_headers = set(self.allowed_headers) | set(oauth_reply_headers(request.path))
            filtered_headers = {
                key: value for key, value in response.headers.items() if key in kept_headers
            }

            response.headers.clear()

            for key, value in filtered_headers.items():
                response.headers.add_header(key, value)

            return response

    def register_service(self, base_url: str, deploy_path: str, csrf_exempt: bool = True):
        """Registers a single service with the Flask application

        Args:
            base_url (str): The base URL of the service.
            deploy_path (str): The deployment path of the service
            csrf_exempt (bool, optional): Whether to exempt the services from CSRF protection. Defaults to True.
        """
        self._logger.info("Registering service %s at %s", base_url, deploy_path)

        try:
            resource_json = self._fetch_resource_document(base_url)
        except requests.exceptions.RequestException as ex:
            self._logger.error("Could not fetch resource document for %s: %s", base_url, ex)
            return

        self._logger.info("Discovered %s endpoints:", deploy_path)
        for remote_path, properties in resource_json.items():
            self._logger.info("- %s", remote_path)

            properties.setdefault(
                "rate_limit",
                self.get_service_config("DEFAULT_RATE_LIMIT", [1000, 86400]),
            )
            properties.setdefault("scopes", self.get_service_config("DEFAULT_SCOPES", []))
            properties.setdefault("authorization", True)
            properties.setdefault("cache", None)

            # Create the view
            rule_name = local_path = (
                deploy_path
                if remote_path == "/"
                else os.path.join(deploy_path, remote_path.rstrip("/")[1:])
            )
            proxy_view = ProxyView.as_view(rule_name, deploy_path, base_url)

            if csrf_exempt:
                extensions.csrf.exempt(proxy_view)

            # If configured by the webservice, decorate view with the cache service
            if properties["cache"] is not None:
                cache = properties["cache"]
                proxy_view = extensions.cache_service.cached(
                    timeout=cache.get("timeout", 60000),
                    include_query_parameters=cache.get("query_parameters", True),
                    excluded_parameters=cache.get("excluded_parameters", []),
                )(proxy_view)

            # Decorate view with the rate limiter service
            counts = properties["rate_limit"][0]
            per_second = properties["rate_limit"][1]
            proxy_view = extensions.limiter_service.shared_limit(
                counts=counts,
                per_second=per_second,
            )(proxy_view)

            extensions.limiter_service.group_endpoint(local_path, counts, per_second)

            # Decorate view with the auth service, unless explicitly disabled
            if properties["authorization"]:
                proxy_view = extensions.auth_service.require_oauth(properties["scopes"])(
                    proxy_view
                )

            # Register the view with Flask
            self._app.add_url_rule(
                rule_name,
                endpoint=local_path,
                view_func=proxy_view,
                methods=properties["methods"],
                provide_automatic_options=True,
            )

    def _fetch_resource_document(self, base_url: str) -> dict:
        """
        Fetches the resource document for a given base URL.

        Args:
            base_url (str): The base URL of the service.

        Returns:
            A dictionary containing the resource document.
        """

        resource_url = urljoin(base_url, self.get_service_config("RESOURCE_ENDPOINT", "/"))

        try:
            timeout = self.get_service_config("RESOURCE_TIMEOUT", 5)
            response = requests.get(resource_url, timeout=timeout)
            response.raise_for_status()

            extensions.storage_service.set(resource_url, response.json())
            return response.json()
        except requests.exceptions.RequestException as ex:
            if extensions.storage_service.has(resource_url):
                self._logger.info("Using cached resource document for %s", resource_url)
                return extensions.storage_service.get(resource_url)
            else:
                raise ex


class LimiterService(GatewayService, Limiter):
    """A service that provides rate limiting functionality for API endpoints.

    This service extends the `GatewayService` and `Limiter` classes to provide rate limiting functionality
    for API endpoints. It defines methods for registering hooks to track request processing time and
    shared limits for rate limiting.

    """

    def __init__(self, name: str = "LIMITER_SERVICE"):
        """Initializes a new instance of the `LimiterService` class.

        Args:
            name (str, optional): The name of the service. Defaults to "LIMITER_SERVICE".
        """
        GatewayService.__init__(self, name)
        Limiter.__init__(
            self, key_func=self._key_func, in_memory_fallback_enabled=True, auto_check=False
        )
        self._symbolic_ratelimits = {}

    def init_app(self, app: Flask):
        """Initializes the service with the specified Flask application.

        This method initializes the service with the specified Flask application by setting default
        configuration values and registering hooks.

        Args:
            app (Flask): The Flask application to initialize the service with.
        """
        GatewayService.init_app(self, app)

        app.config.setdefault("RATELIMIT_STORAGE_URI", self.get_service_config("STORAGE_URI"))
        app.config.setdefault("RATELIMIT_STRATEGY", self.get_service_config("STRATEGY"))
        app.config.setdefault(
            "RATELIMIT_HEADERS_ENABLED", self.get_service_config("HEADERS_ENABLED", True)
        )

        Limiter.init_app(self, app)

        self._ratelimit_groups = self.get_service_config("GROUPS", {})

        self._register_hooks(app)

    def _register_hooks(self, app: Flask):
        """Registers hooks for tracking request processing time.

        This method registers hooks for tracking request processing time before and after each request.

        Args:
            app (Flask): The Flask application to register the hooks with.
        """

        @app.before_request
        def _before_request_hook():
            g.request_start_time = time.time()

        def _token_authenticated(sender, token=None, **kwargs):
            client = OAuth2Client.query.filter_by(id=token.client_id).first()
            level = getattr(client, "ratelimit", 1.0) if client else 0.0
            headers = Headers(request.headers.items())
            headers.add_header("X-Adsws-Ratelimit-Level", str(level))
            request.headers = headers

        token_authenticated.connect(_token_authenticated, weak=False)

    def limit(
        self,
        limit_value: str = None,
        counts: int = None,
        per_second: int = None,
        scope: str = None,
        key_func: Callable[[], str] = None,
        error_message: str = None,
        exempt_when: Callable[[], bool] = None,
        override_defaults: bool = True,
        deduct_when: Callable[[Response], bool] = None,
        cost: int | Callable[[], int] = None,
    ):
        return self._limit_and_check(
            limit_value,
            counts,
            per_second,
            scope,
            key_func,
            error_message,
            exempt_when,
            override_defaults,
            deduct_when,
            cost,
            shared=False,
        )

    def shared_limit(
        self,
        limit_value: str = None,
        counts: int = None,
        per_second: int = None,
        scope: str = None,
        key_func: Callable[[], str] = None,
        error_message: str = None,
        exempt_when: Callable[[], bool] = None,
        override_defaults: bool = True,
        deduct_when: Callable[[Response], bool] = None,
        cost: int | Callable[[], int] = None,
    ):
        return self._limit_and_check(
            limit_value,
            counts,
            per_second,
            scope,
            key_func,
            error_message,
            exempt_when,
            override_defaults,
            deduct_when,
            cost,
            shared=True,
        )

    def group_endpoint(self, endpoint: str, counts: int, per_second: int):
        for group, values in self._ratelimit_groups.items():
            if any(re.match(pattern, endpoint) for pattern in values.get("patterns", [])):
                if group not in self._symbolic_ratelimits.keys():
                    self._symbolic_ratelimits[group] = {
                        "name": group,
                        "counts": values.get("counts", counts),
                        "per_second": values.get("per_second", per_second),
                    }

                self._logger.info(f'"{endpoint}" added to limiter group "{group}"')
                self._symbolic_ratelimits[endpoint] = self._symbolic_ratelimits[group]
                break

    def clear_limits(self, request_endpoint: str, scope: str):
        if request_endpoint == "*":
            self._logger.info("Clearing all limits")
            self.reset()
        else:
            defaults, decorated = self.limit_manager.resolve_limits(self._app, request_endpoint)
            all_limits = list(defaults) + list(decorated)
            for limit in all_limits:
                key = limit.limit.key_for(request_endpoint, scope)
                self._logger.info("Clearing limit for key %s", key)
                self.storage.clear(key)

            extensions.storage_service.delete(
                f"{self._name}//{self._key_func(request_endpoint)}/time"
            )
            extensions.storage_service.delete(
                f"{self._name}//{self._key_func(request_endpoint)}/count"
            )

    def _limit_and_check(
        self,
        limit_value: str = None,
        counts: int = None,
        per_second: int = None,
        scope: str = None,
        key_func: Callable[[], str] = None,
        error_message: str = None,
        exempt_when: Callable[[], bool] = None,
        override_defaults: bool = True,
        deduct_when: Callable[[Response], bool] = None,
        cost: int | Callable[[], int] = None,
        shared: bool = False,
    ):
        if limit_value is None and (counts is None or per_second is None):
            raise ValueError("Either limit_value or counts and per_second must be provided")

        def inner(func):
            LimitDecorator(
                self,
                limit_value=(
                    limit_value
                    if limit_value
                    else lambda: self._calculate_limit_value(counts, per_second)
                ),
                scope=scope if scope else self._scope_func,
                shared=shared,
                key_func=key_func if key_func else self._key_func,
                error_message=error_message,
                exempt_when=exempt_when,
                override_defaults=override_defaults,
                deduct_when=deduct_when,
                cost=cost if cost else self._cost_func,
            )(func)

            @wraps(func)
            def check(*args, **kwargs):
                self.check()
                return func(*args, **kwargs)

            return check

        return inner

    def _calculate_limit_value(self, counts: int, per_second: int) -> str:
        """Calculates the limit string for the specified counts and per second values.

        This function is called on each request which is why it is possible to have individual
        rate limits for each user.

        Args:
            counts (int): The maximum number of requests allowed per `per_second`.
            per_second (int): The time window in seconds for the rate limit.
        Returns:
            str: The limit string value for the rate limit.
        """
        client = getattr(current_token, "client", None)
        multiplier = getattr(client, "ratelimit_multiplier", 1.0)
        individual_multipliers = getattr(client, "individual_ratelimit_multipliers", None)

        if individual_multipliers:
            multiplier = next(
                (
                    value
                    for pattern, value in individual_multipliers.items()
                    if re.match(pattern, request.endpoint)
                ),
                multiplier,
            )

        if request.endpoint in self._symbolic_ratelimits:
            counts: int = self._symbolic_ratelimits[request.endpoint]["counts"]
            per_second: int = self._symbolic_ratelimits[request.endpoint]["per_second"]

        return "{0}/{1} second".format(int(counts * multiplier), per_second)

    def _cost_func(self) -> int:
        """Calculates the cost for the rate limit.

        This method calculates the cost for the rate limit based on the processing time of the request.

        Returns:
            int: The cost for the rate limit.
        """

        self._calc_new_mean_time()

        if self.get_service_config("SCALING_COST_ENABLED", False):

            request_count = float(
                extensions.storage_service.get(f"{self._name}//{self._key_func()}/count") or 0
            )

            if request_count > self.get_service_config("SCALING_COST_THRESHOLD", 100):

                request_mean_time = float(
                    extensions.storage_service.get(f"{self._name}//{self._key_func()}/time") or 0
                )

                request_time = getattr(g, "processing_time", 0)

                if request_time <= request_mean_time:
                    return 1

                # Calculate the ratio of processing time to mean time
                ratio = request_time / request_mean_time

                # Calculate the cost based on the log2 of the ratio
                #
                # Example:
                # 1 + log(1, 2) * 5 = 1 + 0 = 1
                # 1 + log(2, 2) * 5 = 1 + 1 * 5 = 6
                # 1 + log(3, 2) * 5 ≈ 1 + 1.585 * 5 ≈ 9.925
                return 1 + min(int(math.log(ratio, 2) * 5), 9)

        return 1

    def _calc_new_mean_time(self):
        processing_time: float = max(0.0, time.time() - g.request_start_time)

        key_time: str = f"{self._name}//{self._key_func()}/time"
        key_count: str = f"{self._name}//{self._key_func()}/count"

        existing_time: float = float(extensions.storage_service.get(key_time) or 0)
        request_count: int = int(extensions.storage_service.get(key_count) or 0)

        new_mean_time = ((existing_time * request_count) + processing_time) / (request_count + 1)

        extensions.storage_service.set(key_time, new_mean_time)
        extensions.storage_service.set(key_count, request_count + 1)

        g.processing_time = processing_time

    def _key_func(self, request_endpoint=None) -> str:
        """Returns the key for the rate limit.

        This method returns the key for the rate limit based on the API endpoint.

        Returns:
            str: The key for the rate limit.
        """

        request_endpoint = request_endpoint or request.endpoint

        if request_endpoint in self._symbolic_ratelimits:
            return self._symbolic_ratelimits[request_endpoint]["name"]
        return request_endpoint

    def _scope_func(self, endpoint_name: str) -> str:
        """Returns the scope for the rate limit.

        This method returns the scope for the rate limit based on the OAuth user.
        If the user coild not be determined the remote address is used.

        Args:
            endpoint_name (str): The name of the API endpoint.

        Returns:
            str: The scope for the rate limit.
        """
        # MCP OAuth phase 4 (card 4.5b): one count per user for all their MCP apps
        if current_token and current_token.grant_id is not None:
            return "{email}:mcp".format(email=current_token.user.email)
        if current_token:
            return "{email}:{client}".format(
                email=current_token.user.email, client=current_token.client_id
            )

        elif current_user.is_authenticated and not current_user.is_anonymous_bootstrap_user:
            return "{email}".format(email=current_user.email)

        else:
            return get_remote_address()


# Used when REDIS_SERVICE_URL is not set, by RedisService and ClientMetadataService
DEFAULT_REDIS_URL = "redis://redis:6379/0"


class RedisService(GatewayService):
    """A service class for interacting with a Redis database.

    Args:
        name (str): The name of the service.
        strict (bool): Whether to use strict Redis or not.
        **kwargs: Additional keyword arguments to pass to the Redis client.

    """

    def __init__(self, name: str = "REDIS_SERVICE", strict: bool = True, **kwargs):
        super().__init__(name)
        self._redis_client = None
        self._provider_class = StrictRedis if strict else Redis
        self._provider_kwargs = kwargs

    def init_app(self, app: Flask):
        super().init_app(app)

        redis_url = self.get_service_config("URL", DEFAULT_REDIS_URL)
        self._redis_client = self._provider_class.from_url(redis_url, **self._provider_kwargs)

    def alive(self) -> bool:
        """Checks if the Redis database is alive.

        Returns:
            bool: True if the Redis database is alive, False otherwise.
        """
        try:
            return self._redis_client.ping()
        except:  # noqa
            return False

    def get_connection_pool(self):
        if self._redis_client:
            return self._redis_client.connection_pool
        else:
            return None

    def __getattr__(self, name):
        return getattr(self._redis_client, name, None)

    def __getitem__(self, name):
        return self._redis_client[name]

    def __setitem__(self, name, value):
        self._redis_client[name] = value

    def __delitem__(self, name):
        del self._redis_client[name]


class StorageService(GatewayService):
    """A service class for interacting with storage.

    This class provides methods for setting, getting, deleting, and incrementing values in storage.
    It supports both Redis storage and fallbacks to memory storage in case Redis is down.
    """

    def __init__(self, name: str = "STORAGE_SERVICE"):
        super().__init__(name)
        self._fallback_storage: dict = {}

    def init_app(self, app: Flask, redis_service: RedisService):
        super().init_app(app)
        self._redis_service = redis_service
        self._redis_down = False
        self._serializer = RedisSerializer()

    def _serialize(self, value: any) -> str | bytes:
        """Serializes the given value.

        Args:
            value (any): The value to serialize.

        Returns:
            str | bytes: The serialized value.
        """
        if isinstance(value, (int, float, str)):
            return str(value)
        else:
            return self._serializer.dumps(value)

    def _transfer_to_redis(self):
        """
        Transfers the data from the fallback storage to Redis.

        This method iterates over the items in the fallback storage and transfers them to Redis.
        After the transfer is complete, the fallback storage is cleared.
        """
        for key, value in self._fallback_storage.items():
            if isinstance(value, dict):
                value = json.dumps(value)
            self._redis_service.set(key, self._serialize(value))
        self._fallback_storage.clear()

    def handle_redis_exception(func):
        def wrapper(self, *args, **kwargs):
            if self._redis_down and self._redis_service.alive():
                self._redis_down = False
                self._logger.info("Redis is back up, transferring data from fallback storage")
                self._transfer_to_redis()

            try:
                return func(self, *args, **kwargs)
            except (ConnectionError, TimeoutError):
                self._redis_down = True
                self._logger.warning("Redis is down, falling back to local storage")
                return func(self, *args, **kwargs)
            except Exception as ex:
                self._logger.error("Failed to handle Redis exception", ex)
                raise

        return wrapper

    @handle_redis_exception
    def set(self, key: str, value: str, timeout: int = None) -> bool:
        if not self._redis_down:
            value = self._serialize(value)

            if timeout is None:
                return bool(self._redis_service.set(key, value))
            else:
                return bool(self._redis_service.setex(key, timeout, value))
        else:
            self._fallback_storage[key] = value
            return True

    @handle_redis_exception
    def get(self, key: str) -> str:
        if not self._redis_down:
            value = self._redis_service.get(key)

            if value is not None:
                value = self._serializer.loads(value)

            return value
        else:
            return self._fallback_storage.get(key)

    @handle_redis_exception
    def delete(self, key: str) -> bool:
        if not self._redis_down:
            return bool(self._redis_service.delete(key))
        else:
            return bool(self._fallback_storage.pop(key, None))

    @handle_redis_exception
    def incr(self, key: str) -> int:
        if not self._redis_down:
            return self._redis_service.incr(key)
        else:
            self._fallback_storage[key] = self._fallback_storage.get(key, 0) + 1
            return self._fallback_storage[key]

    @handle_redis_exception
    def incrby(self, key: str, increment: int) -> int:
        if not self._redis_down:
            return self._redis_service.incrby(key, increment)
        else:
            self._fallback_storage[key] = self._fallback_storage.get(key, 0) + increment
            return self._fallback_storage[key]

    @handle_redis_exception
    def incrbyfloat(self, key: str, increment: float) -> float:
        if not self._redis_down:
            return self._redis_service.incrbyfloat(key, increment)
        else:
            self._fallback_storage[key] = self._fallback_storage.get(key, 0.0) + increment
            return self._fallback_storage[key]

    @handle_redis_exception
    def has(self, key: str) -> bool:
        if not self._redis_down:
            return bool(self._redis_service.exists(key))
        else:
            return key in self._fallback_storage


class CacheService(GatewayService, Cache):
    """A service class that provides caching functionality for the API Gateway."""

    def __init__(self, name: str = "CACHE_SERVICE"):
        GatewayService.__init__(self, name)
        Cache.__init__(self)

    def init_app(self, app: Flask):
        GatewayService.init_app(self, app)

        app.config.setdefault("CACHE_REDIS_URL", self.get_service_config("REDIS_URI"))
        app.config.setdefault("CACHE_TYPE", self.get_service_config("CACHE_TYPE", "RedisCache"))

        Cache.init_app(self, app)

    def clear_cache(self, request_path: str, parameters: dict) -> bool:
        """Clears the cache for the specified request path and parameters.

        Args:
            request_path (str): The request path.
            parameters (dict): The request parameters used to construct the cache key.

        Returns:
            bool: True if the cache is cleared successfully, False otherwise.
        """
        if request_path == "*":
            self._logger.info("Clearing all cache")
            return self.clear()

        params_tuple = list(parameters.items()) if parameters else []
        key = self._make_cache_key(request_path, params_tuple)
        self._logger.info("Clearing cache for key %s", key)
        return self.delete(key)

    def cached(
        self,
        timeout: int = None,
        unless: int = None,
        forced_update: int = None,
        response_filter: int = None,
        include_query_parameters: bool = True,
        excluded_parameters: list = [],
    ) -> Callable:
        """
        Decorator that caches the response of a function/method.

        Args:
            timeout (int, optional): The cache timeout in seconds. Defaults to None.
            unless (int, optional): The cache will not be used if the function/method returns a value equal to this parameter. Defaults to None.
            forced_update (int, optional): The cache will be forcibly updated if the function/method returns a value equal to this parameter. Defaults to None.
            response_filter (int, optional): The cache will be filtered using this parameter. Defaults to None.
            include_query_parameters (bool, optional): Determines whether to include query parameters in the cache key. Defaults to True.
            excluded_parameters (list, optional): List of parameters to exclude from the cache key. Defaults to [].

        Returns:
            Callable: The decorated function/method.
        """
        return Cache.cached(
            self,
            timeout=timeout,
            unless=unless,
            forced_update=forced_update,
            response_filter=response_filter,
            make_cache_key=lambda *args, **kwargs: self._make_cache_key_from_request(
                include_query_parameters, excluded_parameters
            ),
        )

    def _make_cache_key_from_request(
        self, include_query_parameters: bool, excluded_parameters: list
    ) -> str:
        """
        Generate a cache key based on the request.

        Args:
            include_query_parameters (bool): Flag indicating whether to include query parameters in the cache key.
            excluded_parameters (list): List of query parameters to exclude from the cache key.

        Returns:
            str: The generated cache key.
        """
        request_params = []
        if include_query_parameters:
            request_params = sorted(
                (k, v) for (k, v) in request.args.items(multi=True) if k not in excluded_parameters
            )

        return self._make_cache_key(request.path, request_params)

    def _make_cache_key(
        self,
        request_path: str,
        request_params: list[tuple[str, str]] = None,
        hash_method: Callable = hashlib.md5,
    ) -> str:
        """Generate a cache key for the given request.

        Args:
            request_path (str): The path of the request.
            request_params (list[tuple[str, str]], optional): The parameters of the request. Defaults to None.
            hash_method (Callable, optional): The hash method to use. Defaults to hashlib.md5.

        Returns:
            str: The generated cache key.
        """
        cache_key = "view/%s" % request_path

        if request_params:
            args_as_bytes = str(request_params).encode()
            cache_arg_hash = hash_method(args_as_bytes)
            cache_arg_hash = str(cache_arg_hash.hexdigest())

            cache_key += "/{}".format(cache_arg_hash)

        return cache_key


class SecurityService(GatewayService, Security):
    """A service for managing user authentication and authorization.

    This service provides methods for creating and managing users and roles, changing passwords and email addresses,
    and generating and verifying email verification tokens.


    """

    def __init__(self, name: str = "SECURITY_SERVICE"):
        GatewayService.__init__(self, name)
        Security.__init__(self, register_blueprint=False)

    def init_app(self, app: Flask):
        GatewayService.init_app(self, app)
        app.config.setdefault(
            "SECURITY_PASSWORD_HASH", self.get_service_config("PASSWORD_HASH", "pbkdf2_sha512")
        )
        app.config.setdefault(
            "SECURITY_PASSWORD_SALT",
            self.get_service_config("PASSWORD_SALT", app.config.get("SECRET_KEY")),
        )
        app.config.setdefault("SECURITY_STATIC_FOLDER", None)

        Security.init_app(
            self,
            app,
            datastore=SQLAlchemyUserDatastore(extensions.db, User, Role),
            anonymous_user=AnonymousUser,
        )

        self._token_serializer = URLSafeTimedSerializer(self.get_service_config("SECRET_KEY"))

    def create_user(self, email: str, password: str, **kwargs) -> User:
        """Creates a new user with the specified email and password.

        Args:
            email (str): The email of the user.
            password (str): The password of the user.
            roles (list, optional): The roles of the user. Defaults to None.
            kwargs (dict): Additional keyword arguments to pass to the user.

        Raises:
            ValueError: If the email or password is invalid.

        Returns:
            User: The created user.
        """

        email = self._mail_util.validate(email)
        pbad, password = self._password_util.validate(password, True)

        if pbad is not None:
            raise ValueError(", ".join(pbad))

        # Passwords are hashed in the setter of the model. No need to do it here.
        user = self.datastore.create_user(email=email, password=password, **kwargs)
        self.datastore.commit()

        return user

    def create_role(self, name: str, description: str = None, **kwargs) -> Role:
        """Creates a new role with the specified name and description.

        Args:
            name (str): The name of the role.
            description (str, optional): The description of the role. Defaults to None.
            kwargs (dict): Additional keyword arguments to pass to the role.

        Returns:
            Role: The created role.
        """
        role = self.datastore.create_role(name=name, description=description, **kwargs)
        self.datastore.commit()
        return role

    def add_role_to_user(self, user: User, role: Role) -> bool:
        """Adds the specified role to the specified user.

        Args:
            user (User): The user to add the role to.
            role (Role): The role to add to the user.

        Returns:
            bool: True if the role was added successfully, False otherwise.
        """
        if self.datastore.add_role_to_user(user, role):
            self.datastore.commit()
            return True
        else:
            return False

    def change_password(self, user: User, password: str) -> User:
        """
        Change the password for a given user.

        Args:
            user (User): The user object for which to change the password.
            password (str): The new password to set for the user.

        Raises:
            ValueError: If the new password is invalid.

        Returns:
            User: The updated user object.
        """
        pbad, password = self._password_util.validate(password, True)

        if pbad is not None:
            raise ValueError(", ".join(pbad))

        user = self.datastore.db.session.merge(user)
        user.password = password
        # MCP OAuth (card 3.9c): a new password, by change or reset, signs every MCP app out.
        # Same commit as the password. Personal tokens are not touched.
        extensions.client_metadata_service.revoke_grants(McpGrant.user_id == user.fs_uniquifier)
        self.datastore.commit()

        return user

    def validate_email(self, email: str) -> bool:
        """
        Validate an email address.

        Args:
            email (str): The email address to validate.

        Returns:
            bool: True if the email address is valid, False otherwise.
        """
        try:
            self._mail_util.validate(email)
        except Exception:
            return False

        return True

    def change_email(self, user: User, email: str) -> User:
        """
        Change the email of a user.

        Args:
            user (User): The user object to update.
            email (str): The new email address for the user.

        Returns:
            User: The updated user object.
        """
        email = self._mail_util.validate(email)

        user = self.datastore.db.session.merge(user)
        user.email = email
        self.datastore.commit()

        return user

    def generate_email_token(self, user_id: str = None) -> str:
        """
        Generate an email verification token for the provided user.

        If no user id is provided, the current user is used.

        Returns:
            str: The email verification token.
        """
        if user_id is None:
            user_id = current_user.id

        return self.generate_token(user_id, salt=self.get_service_config("VERIFY_EMAIL_SALT"))

    def generate_password_token(self, user_id: str = None) -> str:
        """
        Generate a password reset token for the current user.

        Returns:
            str: The password reset token.
        """

        if user_id is None:
            user_id = current_user.id
        current_app.logger.info("Generating password token for user: {}".format(user_id))

        return self.generate_token(user_id, salt=self.get_service_config("VERIFY_PASSWORD_SALT"))

    def generate_token(self, content: str, salt: str):
        """
        Generate a token for the given content and salt.

        Returns:
            str: The generated token.
        """
        return self._token_serializer.dumps(content, salt=salt)

    def verify_password_token(self, token: str) -> User:
        """
        Verifies the password reset token and returns the associated user.

        Args:
            token (str): The password reset token to verify.

        Returns:
            User: The user associated with the token if it's valid, None otherwise.
        """
        salt = self.get_service_config("VERIFY_PASSWORD_SALT")
        return self.verify_token(token, salt)

    def verify_email_token(self, token: str) -> User:
        """
        Verifies the email confirmation token and returns the associated user.

        Args:
            token (str): The email confirmation token to verify.

        Returns:
            User: The user associated with the token if it's valid, None otherwise.
        """
        salt = self.get_service_config("VERIFY_EMAIL_SALT")
        return self.verify_token(token, salt)

    def verify_token(self, token: str, salt: str) -> User:
        """
        Verify email token and return the User object associated with the token.

        Args:
            token (str): The email verification token.

        Raises:
            ValueError: If the token is invalid or expired.
            NotFoundError: If no user is associated with the verification token.
            ValueError: If the user's email has already been validated.

        Returns:
            User: The user object associated with the verification token.
        """
        try:
            user_id = self._token_serializer.loads(token, max_age=86400, salt=salt)
        except Exception as ex:
            self._logger.warning(
                "{0} verification token not validated. Reason: {1}".format(token, ex)
            )
            raise ValueError("unknown verification token")
        current_app.logger.info("Verifying token for user: {}".format(user_id))
        user: User = User.query.filter_by(id=user_id).first()

        if user is None:
            raise NotFoundError("no user associated with that verification token")

        return user


class KafkaProducerService(GatewayService):
    def __init__(self, name: str = "KAFKA_PRODUCER_SERVICE"):
        GatewayService.__init__(self, name)

    def init_app(self, app: Flask):
        super().init_app(app)
        self._producer = self._init_producer()
        self._register_hooks(app)

    def _init_producer(self) -> KafkaProducer | None:
        try:
            return KafkaProducer(
                bootstrap_servers=",".join(
                    self.get_service_config("BOOTSTRAP_SERVERS", ["localhost:9092"])
                ),
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                request_timeout_ms=self.get_service_config("REQUEST_TIMEOUT_MS", 500),
                acks=0,  # Fire and forget. We don't want issues with the broker to affect the Gateway.
            )
        except Exception as ex:
            self._logger.error("Could not connect to Kafka: %s", ex)
            return None

    def _register_hooks(self, app: Flask):
        @app.after_request
        def _after_request_hook(response: Response):
            if self._producer is not None:
                try:
                    real_user = current_user._get_current_object()
                except RuntimeError:
                    current_app.logger.exception("Unable to collect real user. Most likely due to unbound session.")
                    return response
                self._producer.send(
                    self.get_service_config("REQUEST_TOPIC"),
                    {
                        "user_id": real_user.get_id(),
                        "client_id": (
                            current_token.client_id
                            if current_token and hasattr(current_token, "client")
                            else ""
                        ),
                        "endpoint": request.endpoint,
                        "method": request.method,
                        "timestamp": datetime.now().isoformat(),
                        "status_code": response.status_code,
                    },
                )

            return response

    def __getattr__(self, name):
        return getattr(self._producer, name, None)

    def __getitem__(self, name):
        return self._producer[name]

    def __setitem__(self, name, value):
        self._producer[name] = value

    def __delitem__(self, name):
        del self._producer[name]


class ClientMetadataService(GatewayService):
    """MCP OAuth: the apps that sign in with a client_id URL (CIMD), and their client rows.

    Checks an app's client_id URL, downloads its metadata document and keeps one shared
    client row per app (plan Q5, card 2.8). Only /authorize downloads the document, and
    only for a signed-in user (card 2.5f, built by the caller). The rules themselves
    (allowlist, URL check, safe download, document check) are in cimd.py.

    Phase 3 adds what authlib and the consent views need: the client lookup, the consent
    request lookup, saving tokens and revoking grants.

    Settings are MCP_OAUTH_* (the service name), like phase 1, so every MCP OAuth setting
    has one prefix.
    """

    def __init__(self, name: str = "MCP_OAUTH"):
        super().__init__(name)
        self.allowlist = cimd.Allowlist(())

    def init_app(self, app: Flask, redis_client=None):
        """Reads the settings and builds the allowlist.

        Args:
            app (Flask): The Flask application to initialize.
            redis_client (optional): A plain Redis client for the fetch limits. Tests pass
                their own; by default the service makes one from REDIS_SERVICE_URL.
        """
        super().init_app(app)
        if redis_client is None:
            # A client of its own, with a short socket timeout: the shared client has none,
            # so a Redis that accepts connections but never answers would hold /authorize
            # with no end. A timeout is a RedisError, so the limits fail closed.
            # A plain StrictRedis, not a RedisService: a second RedisService would register
            # itself as app.redis_service and replace the shared one, also with MCP OAuth off.
            redis_client = StrictRedis.from_url(
                app.config.get("REDIS_SERVICE_URL", DEFAULT_REDIS_URL),
                socket_timeout=cimd.REDIS_TIMEOUT_SECONDS,
                socket_connect_timeout=cimd.REDIS_TIMEOUT_SECONDS,
            )
        self._redis_client = redis_client
        # Off (MCP_OAUTH_ISSUER unset): empty allowlist, so every client_id is refused and the
        # Redis client never connects. On: parse_allowlist checks the allowlist's shape here.
        enabled = mcp_oauth_enabled(app.config)
        entries = cimd.parse_allowlist(self.get_service_config("ALLOWLIST")) if enabled else ()
        self.allowlist = cimd.Allowlist(entries)

    def check_client_id(self, client_id) -> cimd.AllowlistEntry:
        """Checks an app's client_id URL against the URL rules and the allowlist (cards 2.3, 2.4).

        Args:
            client_id: The client_id query parameter, as the app sent it.

        Returns:
            cimd.AllowlistEntry: The allowlist entry the URL belongs to.

        Raises:
            CimdError: INVALID_CLIENT_ID or APP_NOT_ALLOWED.
        """
        return cimd.check_client_id_url(client_id, self.allowlist, self._logger)

    def fetch_document(self, client_id: str, host: str, user_key: str) -> cimd.FetchedDocument:
        """Downloads and parses the app's document, within the fetch limits (card 2.6).

        Sign-ins of other apps and existing tokens are not affected by a failure; the
        caller shows "try again in a minute".

        Args:
            client_id (str): The app's client_id URL, already checked by check_client_id.
            host (str): The host of its allowlist entry; the host's fetch limit counts it.
            user_key (str): The signed-in user who caused the download (their
                fs_uniquifier); the download counts against that user's limit.

        Returns:
            cimd.FetchedDocument: The parsed document and when it was downloaded.

        Raises:
            CimdError: TRY_AGAIN_LATER when a limit is hit, Redis is down or the download
                fails.
        """
        try:
            # The user's own count first: a refused attempt then takes no slot of the
            # host's count, which all users share.
            with self._user_slot(user_key):
                self._count_host_download(host)
                document = cimd.download_document(
                    client_id,
                    timeout=self.get_service_config("CIMD_TIMEOUT_SECONDS"),
                    max_bytes=self.get_service_config("CIMD_MAX_BYTES"),
                )
        except CimdError as error:
            if error.kind == cimd.REDIS_DOWN:
                # Redis down: no new sign-in can download, so its own alert text (card 2.6f)
                self._logger.error("MCP OAuth CIMD Redis unavailable: %s", error.reason)
            elif error.kind == cimd.LIMIT_HIT:
                # Our own limit, not a broken app: a warning, not the alert line
                self._logger.warning("MCP OAuth CIMD fetch refused: %s", error.reason)
            else:
                # One fixed text, so an alert can match on it (card 2.6f).
                self._logger.error("MCP OAuth CIMD fetch failed: %r %s", client_id, error.reason)
            raise
        return cimd.FetchedDocument(document=document, fetched_at=int(time.time()))

    def check_document(self, document: dict, client_id: str) -> None:
        """Checks the app's document (card 2.7a), with an ERROR log line for each refusal.

        An allowlisted app with a bad document blocks every new sign-in of that app, so both
        log texts are meant for an alert. A client_id mismatch revokes nothing on its own.

        Args:
            document (dict): The parsed metadata document.
            client_id (str): The client_id URL the document was downloaded from.

        Raises:
            CimdError: INVALID_CLIENT_METADATA; kind CLIENT_ID_MISMATCH when the document
                names another client_id.
        """
        try:
            cimd.validate_document(document, client_id)
        except CimdError as error:
            mismatch = error.kind == cimd.CLIENT_ID_MISMATCH
            what = "client_id mismatch" if mismatch else "document invalid"
            self._logger.error("MCP OAuth CIMD %s: %r %s", what, client_id, error.reason)
            raise

    def client_for_authorize(
        self, client_id: str, entry: cimd.AllowlistEntry, redirect_uri, user_key: str
    ) -> OAuth2Client:
        """The app's row with a fresh, checked copy of its document (cards 2.6a, 2.7, 2.8a).

        A fresh copy (less than 5 minutes old) skips the download. Otherwise the document
        is downloaded with no database transaction open, checked, then the redirect_uri is
        checked, and only then is the copy stored (the plan's order: validate, redirect,
        store). If the download is refused or fails, a copy less than 1 hour old is used
        instead (plan Q6b); a downloaded document that fails the check is still refused.
        Only /authorize calls this, and only for a signed-in user (card 2.5f).

        Args:
            client_id (str): The app's client_id URL, already checked by check_client_id.
            entry (cimd.AllowlistEntry): The allowlist entry check_client_id returned.
            redirect_uri: The redirect_uri query parameter.
            user_key (str): The signed-in user's fs_uniquifier; a download counts against
                that user.

        Returns:
            OAuth2Client: The app's shared client row.

        Raises:
            CimdError: Any refusal of the download, the document or redirect_uri.
        """
        client = self._rows_by_client_id(client_id).first()
        same_app = client is not None and client.allowlist_key == entry.key
        if same_app and client.cimd_copy_is_fresh():
            self._check_redirect_uri(redirect_uri, client.cimd_document["redirect_uris"], client_id)
            return client
        stale_copy_usable = same_app and client.cimd_copy_is_fresh(
            max_age=cimd.STALE_COPY_SECONDS
        )
        # End the read transaction, so no database connection waits on the download (up to 5 s)
        extensions.db.session.commit()
        try:
            fetched = self.fetch_document(client_id, entry.host, user_key=user_key)
        except CimdError:
            # Refused by a limit or failed (already logged): the copy under 1 hour old serves.
            # A redirect_uri it does not list may be new in the app's document, so the
            # download's own error (try again later) stands, not invalid_redirect_uri.
            listed = stale_copy_usable and cimd.redirect_uri_allowed(
                redirect_uri, client.cimd_document["redirect_uris"], client_id
            )
            if not listed:
                raise
            return client
        self.check_document(fetched.document, client_id)
        self._check_redirect_uri(redirect_uri, fetched.document["redirect_uris"], client_id)
        return self.store_document(client_id, entry, fetched)

    def store_document(
        self, client_id: str, entry: cimd.AllowlistEntry, fetched: cimd.FetchedDocument
    ) -> OAuth2Client:
        """Inserts or updates the app's one shared row with the downloaded document.

        The unique index on client_id keeps one row per app. If another pod inserts the row
        between our update and our insert, the insert fails on the index and we update instead.

        Args:
            client_id (str): The app's client_id URL.
            entry (cimd.AllowlistEntry): The allowlist entry of the app.
            fetched (cimd.FetchedDocument): The checked document and its download time.

        Returns:
            OAuth2Client: The app's shared client row, as stored.
        """
        values = {
            "cimd_document": fetched.document,
            "cimd_fetched_at": fetched.fetched_at,
            "allowlist_key": entry.key,
        }
        session = extensions.db.session
        for attempt in range(2):
            if not self._rows_by_client_id(client_id).update(values, synchronize_session=False):
                session.add(
                    OAuth2Client(
                        client_id=client_id, client_id_issued_at=fetched.fetched_at, **values
                    )
                )
            try:
                session.commit()
                break
            except IntegrityError:
                session.rollback()
                if attempt:
                    raise
        return self._rows_by_client_id(client_id).one()

    def query_client(self, client_id: str) -> OAuth2Client | None:
        """authlib's client lookup at /authorize, Allow, Deny and /token (cards 3.6e, 3.8d).

        Only an app on the allowlist: an app taken off MCP_OAUTH_ALLOWLIST gets
        invalid_client. Reads the stored row and never downloads. Personal clients never
        match the allowlist, so they are never returned. Phase 4 (card 4.2): scix-mcp's client
        for the token exchange comes from config, with no row (D1).

        Args:
            client_id (str): The client_id the app sent.

        Returns:
            OAuth2Client | None: The app's shared row, or None (authlib answers invalid_client).
        """
        if client_id == self.get_service_config("EXCHANGE_CLIENT_ID"):
            # Never added to the session. With no secret set, its secret check fails. Its
            # auth method is authlib's default, client_secret_basic, so the code and refresh
            # grants (auth "none") refuse it.
            secret = self.get_service_config("EXCHANGE_CLIENT_SECRET")
            return OAuth2Client(client_id=client_id, client_secret=secret)
        if self.allowlist.match(client_id) is None:
            return None
        return self._rows_by_client_id(client_id).first()

    def get_request(self, request_id: str, user: User) -> McpConsentRequest | None:
        """A stored consent request of this user that has not expired (card 3.4e).

        Args:
            request_id (str): The id from the consent page's URL.
            user (User): The signed-in user; a signed-out visitor matches nothing.

        Returns:
            McpConsentRequest | None: The row, or None if it is unknown, another user's, used
                or expired.
        """
        return McpConsentRequest.query.filter(
            McpConsentRequest.id == request_id,
            McpConsentRequest.user_id == user.get_id(),
            McpConsentRequest.expires_at > time.time(),
        ).first()

    def save_token(self, token: dict, request) -> None:
        """Stores an MCP token that authlib issued at the code exchange or a refresh.

        Only hashes are stored (card 3.1b); `token` is also the reply, so it keeps the plain
        values. The access token lives 1 hour or until the chain's end, whichever comes first
        (card 3.7c). A refresh keeps its chain's id and end, and marks the old refresh token
        replaced in the same commit as the new token (cards 3.8a-b).

        Args:
            token (dict): The token values authlib generated.
            request: authlib's OAuth2Request: a code exchange has `authorization_code`, a
                refresh has `refresh_token`.

        Raises:
            InvalidGrantError: The refresh token's chain has ended.
        """
        old, code = request.refresh_token, request.authorization_code
        source = old or code
        now = int(time.time())
        chain_ends_at = old.chain_ends_at if old else code.auth_time + CHAIN_SECONDS
        # A refresh at or after the chain's end gets nothing (card 3.8a)
        if chain_ends_at <= now:
            raise InvalidGrantError()
        token["expires_in"] = min(ACCESS_TOKEN_SECONDS, chain_ends_at - now)
        if old:
            old.refresh_token_revoked_at = now
        extensions.db.session.add(
            OAuth2Token(
                **{
                    **token,
                    "access_token": hash_secret(token["access_token"]),
                    "refresh_token": hash_secret(token["refresh_token"]),
                },
                client_id=request.client.id,
                user_id=request.user.get_id(),
                audience=self.get_service_config("RESOURCE"),
                grant_id=source.grant_id,
                grant_generation=source.grant_generation,
                # Each consent (code) starts its own chain (card 3.7f)
                chain_id=old.chain_id if old else secrets.token_urlsafe(32),
                chain_ends_at=chain_ends_at,
            )
        )
        extensions.db.session.commit()

    def revoke_grants(self, grant_filter) -> int:
        """Revokes the live grants that match `grant_filter`, with their tokens and codes.

        The grant-lock rule (card 3.9d): lock the grant rows first, mark them revoked, then
        delete. A token issuer locks the grant too, so its token is either committed before
        (and deleted here) or it waits and then sees the grant revoked. Deleting first would
        miss a token committed in between. Locked in id order, so two revokes of the same
        grants (two password changes) cannot deadlock.
        The grant rows stay (card 3.9a). No commit: the caller commits.

        Args:
            grant_filter: A filter on McpGrant, for example one user's grants.

        Returns:
            int: How many grants were revoked.
        """
        locked = (
            McpGrant.query.with_entities(McpGrant.id)
            .filter(grant_filter, McpGrant.revoked_at.is_(None))
            .order_by(McpGrant.id)
            .with_for_update()
        )
        grant_ids = [grant_id for (grant_id,) in locked]
        McpGrant.query.filter(McpGrant.id.in_(grant_ids)).update(
            {"revoked_at": int(time.time())}, synchronize_session=False
        )
        for model in (OAuth2Token, OAuth2Code):
            model.query.filter(model.grant_id.in_(grant_ids)).delete(synchronize_session=False)
        return len(grant_ids)

    def _rows_by_client_id(self, client_id: str):
        """Query for the client row with this client_id (unique index: at most one row)."""
        return OAuth2Client.query.filter_by(client_id=client_id)

    def _check_redirect_uri(self, redirect_uri, listed_uris, client_id: str) -> None:
        """CimdError(INVALID_REDIRECT_URI) unless the document lists redirect_uri (card 2.7c-d)."""
        if not cimd.redirect_uri_allowed(redirect_uri, listed_uris, client_id):
            raise CimdError(
                cimd.INVALID_REDIRECT_URI, "redirect_uri is not listed in the document"
            )

    @contextmanager
    def _user_slot(self, user_key: str) -> Iterator[None]:
        """At most N downloads per signed-in user per minute, shared by all pods (Redis).

        Without it, one account, or a cross-site link opened in a signed-in browser, could
        send made-up {id} URLs and use up the host count that every user of the app shares.

        A download that starts counts, even if it fails: it took a slot of the host's count.
        If the host limit refuses or Redis fails inside the block, nothing was downloaded,
        so the user's slot is given back.
        """
        limit = self.get_service_config("CIMD_FETCHES_PER_USER_PER_MINUTE")
        key = cimd.USER_COUNT_KEY.format(user=user_key)
        member = self._take_slot(key, limit, f"{limit} per minute for one user")
        try:
            yield
        except CimdError as error:
            if error.kind in (cimd.LIMIT_HIT, cimd.REDIS_DOWN):
                self._release_slot(key, member)
            raise

    def _count_host_download(self, host: str):
        """At most N new downloads per app host per minute, shared by all pods (Redis)."""
        limit = self.get_service_config("CIMD_FETCHES_PER_HOST_PER_MINUTE")
        key = cimd.HOST_COUNT_KEY.format(host=host)
        # Not released: each download counts for one window (a sliding minute).
        self._take_slot(key, limit, f"{limit} per minute for {host}")

    def _release_slot(self, key: str, member: str) -> None:
        """Removes one entry that _take_slot added. If Redis is down, it expires on its own."""
        try:
            self._redis_client.zrem(key, member)
        except RedisError:
            pass

    def _take_slot(self, key: str, limit: int, reason: str) -> str:
        """Adds one entry to a Redis count of the last minute, if under `limit`.

        A sorted set of timestamps, changed in one MULTI transaction, so all pods see one
        count. Fails closed: if Redis is down, no download (plan pass 4: no in-memory
        fallback). Returns the entry, so the caller can remove it again. Raises
        CimdError(TRY_AGAIN_LATER) of kind LIMIT_HIT, or REDIS_DOWN when Redis fails.
        """
        now = time.time()
        member = uuid.uuid4().hex
        try:
            pipe = self._redis_client.pipeline(transaction=True)
            pipe.zremrangebyscore(key, "-inf", now - cimd.FETCH_WINDOW_SECONDS)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, cimd.FETCH_WINDOW_SECONDS + 1)
            count = pipe.execute()[2]
        except RedisError as error:
            raise CimdError(
                cimd.TRY_AGAIN_LATER,
                f"fetch limit: Redis unavailable ({error!r})",
                kind=cimd.REDIS_DOWN,
            )
        if count > limit:
            self._release_slot(key, member)
            raise CimdError(cimd.TRY_AGAIN_LATER, f"fetch limit: {reason}", kind=cimd.LIMIT_HIT)
        return member


def _lock_grant(grant_id: int) -> Optional[McpGrant]:
    """The grant row, locked until the commit and read fresh, not from the session's memory.

    Every token issuer locks the grant before it checks it, as every revoke does (card 3.9d).
    None if an account delete removed the grant while we waited; the caller then refuses.
    """
    return McpGrant.query.filter_by(id=grant_id).with_for_update().populate_existing().first()


class McpAuthorizationCodeGrant(AuthorizationCodeGrant):
    """authlib's code grant for MCP apps: public apps (no secret), PKCE by McpCodeChallenge."""

    TOKEN_ENDPOINT_AUTH_METHODS = ["none"]

    def save_authorization_code(self, code, request):
        """At Allow: saves the user's grant and the one-time code, as a hash (cards 3.6a-b, f)."""
        session = extensions.db.session
        user_id = request.user.get_id()
        locked_grant = (
            McpGrant.query.filter_by(user_id=user_id, client_id=request.client.client_id)
            .with_for_update()
            .populate_existing()
        )
        grant = locked_grant.first()
        if grant is None:
            # A first Allow. Two at the same moment both find no row: the second insert waits
            # on the unique index and fails, its savepoint rolls back, and the read below then
            # locks the row the first one committed (it was a 500 before). Any other insert
            # failure leaves no row, and .one() raises.
            try:
                with session.begin_nested():
                    session.add(
                        McpGrant(
                            user_id=user_id,
                            client_id=request.client.client_id,
                            scope="",
                            generation=1,
                            approved_at=int(time.time()),
                        )
                    )
            except IntegrityError:
                pass
            grant = locked_grant.one()
        if grant.revoked_at is not None:
            # A new generation with only what is approved now: nothing from before comes back
            grant.generation += 1
            grant.revoked_at = None
            grant.scope = ""
        # The grant holds the union of all approvals; each code and token keeps its own scope
        grant.scope = " ".join(sorted(set(grant.scope.split()) | set(request.scope.split())))
        grant.approved_at = int(time.time())
        session.add(
            OAuth2Code(
                code=hash_secret(code),
                client_id=request.client.id,
                user_id=user_id,
                grant_id=grant.id,
                grant_generation=grant.generation,
                redirect_uri=request.payload.redirect_uri,
                scope=request.scope,
                code_challenge=request.payload.data["code_challenge"],
                code_challenge_method="S256",
            )
        )
        session.commit()

    def query_authorization_code(self, code, client):
        """At /token: the code, used up at once (cards 3.6g, 3.7a).

        It is deleted before any other check, so a wrong verifier or redirect also uses it up,
        and the delete count decides which of two requests with one code wins. An error reply
        does not commit, but the app's teardown_request (app.py) does.
        """
        row = OAuth2Code.query.filter_by(code=hash_secret(code), client_id=client.id).first()
        if row is None:
            return None
        grant = _lock_grant(row.grant_id)
        used = OAuth2Code.query.filter_by(id=row.id).delete(synchronize_session=False)
        current = (
            grant is not None
            and grant.revoked_at is None
            and grant.generation == row.grant_generation
        )
        return row if used and current and not row.is_expired() else None

    def delete_authorization_code(self, authorization_code):
        # Nothing to do: query_authorization_code already used the code up
        pass

    def authenticate_user(self, authorization_code):
        return User.query.filter_by(fs_uniquifier=authorization_code.user_id).first()


class McpRefreshTokenGrant(RefreshTokenGrant):
    """authlib's refresh grant for MCP apps: each refresh gives a new refresh token (card 3.8a).

    The new token gets the scopes the app asks for that the old token holds; an app that asks
    for none keeps the old token's scopes (card 3.8f). A narrower scope lasts for the rest of
    the chain.
    """

    TOKEN_ENDPOINT_AUTH_METHODS = ["none"]
    INCLUDE_NEW_REFRESH_TOKEN = True

    def authenticate_refresh_token(self, refresh_token):
        """The token row, or None (authlib answers invalid_grant) (cards 3.8a-c, 3.9d).

        A refresh token that was already replaced is a reuse: its whole chain ends, the
        grant's other chains keep working, and an alert line is logged (card 3.8b).
        """
        # grant_id set: MCP rows only, which the partial index on refresh_token covers
        row = OAuth2Token.query.filter(
            OAuth2Token.grant_id.isnot(None),
            OAuth2Token.refresh_token == hash_secret(refresh_token),
        ).first()
        if row is None:
            return None
        grant = _lock_grant(row.grant_id)
        # Read again under the lock: a revoke or a reuse may have deleted it, a refresh may
        # have replaced it
        row = OAuth2Token.query.filter_by(id=row.id).populate_existing().first()
        if row is None:
            return None
        if row.refresh_token_revoked_at:
            grant_id = row.grant_id  # the row is gone after the commit
            deleted = OAuth2Token.query.filter_by(grant_id=grant_id, chain_id=row.chain_id).delete(
                synchronize_session=False
            )
            extensions.db.session.commit()
            # One fixed text, for the alert, and never a token
            current_app.logger.error(
                "MCP OAuth refresh token reused, chain ended: grant %s, %d tokens deleted",
                grant_id,
                deleted,
            )
            return None
        # A chain past its end is refused by save_token. grant is None after an account delete,
        # as in the code exchange above (its token rows are gone too, so this is a second check)
        current = (
            grant is not None
            and grant.revoked_at is None
            and grant.generation == row.grant_generation
        )
        return row if current else None

    def authenticate_user(self, refresh_token):
        return User.query.filter_by(fs_uniquifier=refresh_token.user_id).first()

    def _validate_token_scope(self, token):
        """Drops asked-for scopes the old token does not hold, as /authorize drops unknown ones.

        authlib 1.9.10 refuses the whole refresh instead (invalid_scope), which signs the app
        out when its access token expires (final review, 2026-12-09).
        """
        if self.request.payload.scope:
            self.request.scope = known_scope(self.request.payload.scope, token.scope.split())
            if not self.request.scope:
                raise InvalidScopeError()

    def issue_token(self, user, refresh_token):
        # authlib's issue_token, with the scope checked above (none asked: the old token's)
        return self.generate_token(
            user=user,
            scope=self.request.scope or refresh_token.get_scope(),
            include_refresh_token=self.INCLUDE_NEW_REFRESH_TOKEN,
        )

    def revoke_old_credential(self, refresh_token):
        # Nothing to do: save_token marked it replaced, in the commit of the new token
        pass


class McpRevocationEndpoint(RevocationEndpoint):
    """RFC 7009 /oauth/revoke for MCP apps (card 3.9a): any token of a grant revokes the grant."""

    def authenticate_endpoint_client(self, request):
        # No secret (auth method none), and not query_client: an app taken off the allowlist
        # must still be able to revoke (card 3.9e)
        client = OAuth2Client.query.filter_by(client_id=request.payload.client_id).first()
        if client is None:
            raise InvalidClientError()
        return client

    def query_token(self, token_string, token_type_hint):
        # Only hashes are stored. Both columns are searched (RFC 7009 allows it), MCP rows only.
        hashed = hash_secret(token_string)
        return OAuth2Token.query.filter(
            OAuth2Token.grant_id.isnot(None),
            or_(OAuth2Token.access_token == hashed, OAuth2Token.refresh_token == hashed),
        ).first()

    def revoke_token(self, token, request):
        # The whole grant: every chain and the unused codes; the grant row stays, marked
        extensions.client_metadata_service.revoke_grants(McpGrant.id == token.grant_id)
        extensions.db.session.commit()


class McpTokenExchangeGrant(BaseGrant, TokenEndpointMixin):
    """RFC 8693 token exchange for scix-mcp (card 4.3): an MCP access token for an API token.

    The API token is for the same user, grant and chain, with the MCP token's scope and at
    most its remaining lifetime. It has no audience, so /v1 accepts it, but only for the calls
    scix-mcp makes (mcp_oauth.allowed_call). Stored plain, like personal tokens (D2). No
    refresh token. authlib 1.9.10 has no RFC 8693 code.
    """

    GRANT_TYPE = TOKEN_EXCHANGE_GRANT_TYPE

    def validate_token_request(self):
        try:
            self.request.client = self.authenticate_token_endpoint_client()
        except UnicodeDecodeError:
            # authlib reads the Basic header as UTF-8 and raises on other bytes (was a 500)
            raise InvalidClientError(status_code=401)
        data = self.request.payload.data
        if not data.get("subject_token"):
            raise InvalidRequestError("'subject_token' is required")
        # An access token in, an access token out; requested_token_type is optional
        subject_type = data.get("subject_token_type")
        requested_type = data.get("requested_token_type", ACCESS_TOKEN_TYPE)
        if subject_type != ACCESS_TOKEN_TYPE or requested_type != ACCESS_TOKEN_TYPE:
            raise InvalidRequestError("Only access tokens can be exchanged")

    def create_token_response(self):
        session = extensions.db.session
        service = extensions.client_metadata_service
        subject_hash = hash_secret(self.request.payload.data["subject_token"])
        # MCP access tokens only: a refresh token's hash is in the other column; personal
        # and exchanged tokens have no audience
        subject = OAuth2Token.query.filter(
            OAuth2Token.audience == service.get_service_config("RESOURCE"),
            OAuth2Token.access_token == subject_hash,
        ).first()
        if subject is None:
            raise InvalidGrantError()
        grant = _lock_grant(subject.grant_id)
        # Read again under the lock: a revoke or a refresh-token reuse may have deleted it
        subject = OAuth2Token.query.filter_by(id=subject.id).populate_existing().first()
        now = int(time.time())
        # expires_in 0 would mean "never expires", so only a positive rest is issued
        expires_in = subject.expires_at() - now if subject else 0
        # grant is None after an account delete, as in the code and refresh checks above. Its
        # token rows go with it, so expires_in is already 0 then; this keeps a later change
        # to that check from turning a gone grant into a 500.
        if (
            expires_in <= 0
            or grant is None
            or grant.revoked_at is not None
            or grant.generation != subject.grant_generation
            or service.allowlist.match(subject.client.client_id) is None
        ):
            raise InvalidGrantError()
        token = {
            "access_token": gen_salt(40),
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": subject.scope,
        }
        session.add(
            OAuth2Token(
                access_token=token["access_token"],
                token_type="Bearer",
                scope=subject.scope,
                issued_at=now,
                expires_in=expires_in,
                # The app's shared row, so the allowlist check on each call finds the app
                client_id=subject.client_id,
                user_id=subject.user_id,
                # Copied, so a revoke, a refresh-token reuse or the chain end deletes it too
                grant_id=subject.grant_id,
                grant_generation=subject.grant_generation,
                chain_id=subject.chain_id,
                chain_ends_at=subject.chain_ends_at,
            )
        )
        session.commit()
        return 200, token, self.TOKEN_RESPONSE_HEADER
