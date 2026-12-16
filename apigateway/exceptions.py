from authlib.oauth2 import OAuth2Error
from werkzeug.exceptions import HTTPException


class ValidationError(Exception):
    """
    Exception raised when some user data are invalid
    """

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return repr(self.value)


class NoClientError(Exception):
    """
    Exception raised when no oauth2client is found, but was expected
    """

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return repr(self.value)


class NoTokenError(Exception):
    """
    Exception raised when no oauth2token is found, but was expected
    """

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return repr(self.value)


class NotFoundError(Exception):
    """
    Exception raised when a resource is not found
    """

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return repr(self.value)


class Oauth2HttpError(HTTPException):
    """
    Exception raised when an oauth2 error occurs
    """

    def __init__(self, code, description, body, headers, response=None):
        super().__init__(description, response)
        self.body = body
        self.code = code
        self.headers = headers

    def get_body(self, environ=None, scope=None) -> str:
        return self.body

    def get_headers(self, environ=None, scope=None):
        return self.headers


class CimdError(Exception):
    """
    Exception raised when an MCP app's client_id is refused or its metadata download fails

    `code` is one of the fixed codes in cimd.py, shown on the website's error page.
    `kind` picks the log line (card 2.6f): cimd.LIMIT_HIT is our own limit (a warning, not
    the alert line), cimd.REDIS_DOWN stops every new download (its own alert text), and
    cimd.CLIENT_ID_MISMATCH gets its own alert. None is every other refusal or failure.
    """

    def __init__(self, code: str, reason: str, kind: str = None):
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.kind = kind


class InvalidTargetError(OAuth2Error):
    """
    Exception raised when an app's `resource` is not our MCP server's URL (RFC 8707, card 3.3b)

    authlib has no class for this error. The app gets invalid_target, never free text.
    """

    error = "invalid_target"
    description = "The app's request is not valid. Contact the app's support."
