"""The local web UI (`aptchecker serve`)."""

from .server import create_server, serve

__all__ = ["create_server", "serve"]
