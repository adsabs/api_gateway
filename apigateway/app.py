from adsmutils import ADSFlask
from authlib.integrations.flask_oauth2 import current_token
from flask import Flask, abort, jsonify, request, session, current_app
from flask_restful import Api
from marshmallow import ValidationError as MarshmallowValidationError
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wrappers import Response

from apigateway import exceptions, extensions, mcp_oauth, views
from apigateway.models import User

from opentelemetry.sdk.resources import SERVICE_NAME, Resource

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter

from opentelemetry import metrics
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader, ConsoleMetricExporter


from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter

def register_extensions(app: Flask):
    """Register extensions.

    Args:
        app (Flask): Application object
    """

    extensions.db.init_app(app)
    extensions.ma.init_app(app)

    extensions.cors.init_app(
        app,
        resources={
            # MCP OAuth metadata: public, read by apps on any site, so any origin, any
            # request header (browser apps send MCP-Protocol-Version) and no cookies.
            # Set here, not on the view: the proxy service's after_request hook removes
            # headers set before it. CORS adds its headers after that hook only because
            # it is set up first (Flask runs after_request hooks newest first).
            # All other paths keep the settings below.
            mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH: {
                "origins": "*",
                "send_wildcard": True,
                "allow_headers": "*",
                "supports_credentials": False,
            },
            r"/*": {},
        },
        origins=app.config.get("CORS_DOMAINS"),
        allow_headers=app.config.get("CORS_HEADERS"),
        methods=app.config.get("CORS_METHODS"),
        supports_credentials=True,
        intercept_exceptions=True,
    )

    # MCP OAuth (phase 3): authlib only knows the MCP apps' shared rows, and stores its
    # tokens hashed, with the client's row id (authlib's defaults do neither)
    extensions.oauth2_server.init_app(
        app,
        query_client=extensions.client_metadata_service.query_client,
        save_token=extensions.client_metadata_service.save_token,
    )

    extensions.login_manager.init_app(app)
    extensions.redis_service.init_app(app)
    extensions.security_service.init_app(app)
    extensions.auth_service.init_app(app)
    extensions.proxy_service.init_app(app)
    extensions.limiter_service.init_app(app)
    extensions.cache_service.init_app(app)
    extensions.kakfa_producer_service.init_app(app)
    extensions.storage_service.init_app(app, extensions.redis_service)
    # MCP OAuth: its own Redis client, no in-memory fallback (see its init_app)
    extensions.client_metadata_service.init_app(app)
    extensions.talisman.init_app(app, force_https=False)
    extensions.csrf.init_app(app)


def register_hooks(app: Flask):
    """Register hooks

    Args:
        app (Flask): Application object
    """

    @app.before_request
    def make_session_permanent():
        session.permanent = True

    @app.login_manager.user_loader
    def load_user(user_id):
        return User.query.filter_by(fs_uniquifier=user_id).first()

    @app.login_manager.unauthorized_handler
    def unauthorized():
        """
        flask_login callback when @login_required is not met.
        This overrides the default behavior or re-directing to a login view
        """
        abort(401)
        
    @app.teardown_request
    def teardown_request(exception=None):
        """This function will close active transaction, if there is one
        but only if the session is not dirty - we don't want to do any
        magic (instead of a developer)
        
        use expire_on_commit=False doesn't have the same effect
        http://docs.sqlalchemy.org/en/latest/orm/session_api.html#sqlalchemy.orm.session.Session.commit
        
        The problems we are facing is that a new transaction gets opened
        when session is committed; consequent access to the ORM objects
        opens a new transaction (which never gets closed and is rolled back)
        """
        a = current_app
        if 'sqlalchemy' in a.extensions: # could use self.db but let's be very careful
            sa = a.extensions['sqlalchemy']
            if hasattr(sa, 'db') and hasattr(sa.db, 'session') and sa.db.session.is_active:
                if bool(sa.db.session.dirty):
                    sa.db.session.close() # db server will do rollback
                else:
                    sa.db.session.commit() # normal situation        
    return app


def register_error_handlers(app: Flask):
    """Register error handlers for the Flask app.

    Args:
        app (Flask): The Flask app instance.
    """

    @app.errorhandler(MarshmallowValidationError)
    def marshmallow_validation_error(e):
        return jsonify({"message": e.normalized_messages()}), 400

    @app.errorhandler(exceptions.NotFoundError)
    def not_found_error(e):
        return jsonify({"message": e.value}), 404

    @app.errorhandler(exceptions.ValidationError)
    def validation_error(e):
        return jsonify({"message": e.value}), 400

    @app.errorhandler(exceptions.NoClientError)
    def no_client_error(e):
        return jsonify({"message": e.value}), 500

    @app.errorhandler(401)
    def on_401(e):
        return jsonify({"message": "Unauthorized"}), 401

    @app.errorhandler(405)
    def on_405(e):
        return jsonify({"message": "Method not allowed"}), 405

    @app.errorhandler(404)
    def on_404(e):
        return jsonify({"message": "Not found"}), 404


def register_verbose_exception_logging(app: Flask):
    """Configure logging."""

    def log_exception(exc_info):
        """
        Override default Flask.log_exception for more verbose logging on
        exceptions.
        """
        try:
            oauth_user = current_token.user_id
        except AttributeError:
            oauth_user = None

        app.logger.error(
            """
            Request:     {method} {path}
            IP:          {ip}
            Agent:       {agent_platform} | {agent_browser} {agent_browser_version}
            Raw Agent:   {agent}
            Oauth2:      {oauth_user}
            """.format(
                method=request.method,
                path=request.path,
                ip=request.remote_addr,
                agent_platform=request.user_agent.platform,
                agent_browser=request.user_agent.browser,
                agent_browser_version=request.user_agent.version,
                agent=request.user_agent.string,
                oauth_user=oauth_user,
            ),
            exc_info=exc_info,
        )

    app.log_exception = log_exception


def register_views(flask_api: Api):
    """Registers the views for the Flask application."""
    flask_api.add_resource(views.BootstrapView, "/accounts/bootstrap")
    flask_api.add_resource(views.CSRFView, "/accounts/csrf")
    flask_api.add_resource(views.StatusView, "/accounts/status")
    flask_api.add_resource(views.OAuthProtectedView, "/accounts/protected")
    flask_api.add_resource(views.UserAuthView, "/accounts/user/login")
    flask_api.add_resource(views.LogoutView, "/accounts/user/logout")
    flask_api.add_resource(views.UserManagementView, "/accounts/user")
    flask_api.add_resource(views.UserResolverView, "/accounts/user/<string:id>")
    flask_api.add_resource(views.PersonalTokenView, "/accounts/user/token")
    flask_api.add_resource(views.ChangePasswordView, "/accounts/user/change-password")
    flask_api.add_resource(views.ChangeEmailView, "/accounts/user/change-email")

    flask_api.add_resource(
        views.VerifyEmailView,
        "/accounts/verify/<string:token>",
        "/accounts/user/<string:email>/verify",
    )
    flask_api.add_resource(
        views.ResetPasswordView,
        "/accounts/user/reset-password/<string:token_or_email>",
    )
    flask_api.add_resource(views.UserInfoView, "/accounts/info/<string:account_data>")
    flask_api.add_resource(views.ChacheManagementView, "/admin/cache")
    flask_api.add_resource(views.LimiterManagementView, "/admin/limit")
    flask_api.add_resource(views.UserFeedbackView, "/feedback")
    flask_api.add_resource(views.Resources, "/resources")
    # MCP OAuth metadata. Outside the /v1 mount in prod: wsgi.py sends this one path here.
    flask_api.add_resource(
        views.AuthorizationServerMetadataView, mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH
    )
    # MCP OAuth phase 2. Answers 404 while MCP_OAUTH_ISSUER is unset.
    # GET /oauth/authorize: an app (Claude Code, ChatGPT...) starts a user's sign-in here. It
    # checks the app's client_id URL, sends a signed-out user to the website login, gets a
    # checked copy of the app's document and checks redirect_uri against it.
    flask_api.add_resource(views.AuthorizeView, mcp_oauth.AUTHORIZE_PATH)
    # MCP OAuth phase 3 (404 while the issuer is unset): the consent request (details for
    # the website's page, Allow and Deny), and the token and revoke endpoints
    flask_api.add_resource(views.ConsentView, mcp_oauth.CONSENT_PATH)
    flask_api.add_resource(views.TokenView, mcp_oauth.TOKEN_PATH)
    flask_api.add_resource(views.RevokeView, mcp_oauth.REVOKE_PATH)


def create_app(**config):
    """Create application and initialize dependencies.

    Returns:
        ADSFlask: Application object
    """

    app = ADSFlask(
        __name__,
        static_folder=None,
        template_folder="templates",
        local_config=config,
    )

    # MCP OAuth: stop now on a bad issuer or scopes value, not later in every app's sign-in
    mcp_oauth.check_config(app.config)
    # MCP OAuth: the metadata reply never sets or deletes the session cookie (see the class)
    app.session_interface = mcp_oauth.NoMetadataSessionInterface()

    # old baggage... Consul used to store keys in hexadecimal form
    # so the production/staging databases both convert that into raw bytes
    # but those raw bytes were non-ascii chars (unsafe to pass through
    # env vars). So we must continue converting hex ...
    if app.config.get("SECRET_KEY", None):
        try:
            app.config["SECRET_KEY"] = bytes.fromhex(app.config["SECRET_KEY"])
            app.logger.warning("Converted SECRET_KEY from hex format into bytes")
        except ValueError:
            app.logger.warning("Most likely the SECRET_KEY is not in hex format")

    # Service name is required for most backends,
    # and although it's not necessary for console export,
    # it's good to set service name anyways.
    if app.config.get('ENABLE_OTEL', False):
        resource = Resource(attributes={
            SERVICE_NAME: app.config.get('OTEL_SERVICE_NAME')
        })
        if app.config.get('ENABLE_OTEL') == 'EXPORTER':
            tracerProvider = TracerProvider(resource=resource)
            processor = BatchSpanProcessor(OTLPSpanExporter(endpoint=app.config.get('OTEL_TRACES_ENDPOINT','http://localhost:4318/v1/traces')))
            tracerProvider.add_span_processor(processor)
            trace.set_tracer_provider(tracerProvider)

            if app.config.get('OTEL_ENABLE_METRICS'):
                reader = PeriodicExportingMetricReader(
                    OTLPMetricExporter(endpoint=app.config.get('OTEL_METRICS_ENDPOINT', 'http://localhost:9091/v1/metrics'))
                )
                meterProvider = MeterProvider(resource=resource, metric_readers=[reader])
                metrics.set_meter_provider(meterProvider)

        elif app.config.get('ENABLE_OTEL') == 'CONSOLE':
            tracerProvider = TracerProvider(resource=resource)
            processor = BatchSpanProcessor(ConsoleSpanExporter())
            tracerProvider.add_span_processor(processor)
            trace.set_tracer_provider(tracerProvider)
            
            if app.config.get('OTEL_ENABLE_METRICS'):
                reader = PeriodicExportingMetricReader(ConsoleMetricExporter())
                meterProvider = MeterProvider(resource=resource, metric_readers=[reader])
                metrics.set_meter_provider(meterProvider)

    flask_api = Api(app)
    register_verbose_exception_logging(app)
    register_extensions(app)
    register_hooks(app)
    register_error_handlers(app)
    register_views(flask_api)

    extensions.proxy_service.register_services()

    # Behind the ingress the gateway sees plain http (TLS ends at the AWS load balancer),
    # and authlib refuses OAuth requests on http. Trust X-Forwarded-Proto from the one proxy
    # in front of us (ingress-nginx). x_for=0 keeps request.remote_addr as it is today, so
    # IP-based rate limits do not change. Host, port and prefix are not rewritten either.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=0, x_port=0, x_prefix=0)

    return app


def create_wsgi_application(app: Flask):
    """What gunicorn serves (wsgi.py): the app under /v1, as before, plus one root path."""
    v1_application = DispatcherMiddleware(Response("Not Found", status=404), {"/v1": app})

    def application(environ, start_response):
        # MCP OAuth (RFC 8414): the metadata URL starts at the site root, outside /v1.
        # Only this exact path reaches the app unmounted; everything else is as before.
        if environ.get("PATH_INFO") == mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH:
            return app(environ, start_response)
        return v1_application(environ, start_response)

    return application
