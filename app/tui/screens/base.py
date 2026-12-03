"""Base class for all TUI screens."""
from __future__ import annotations


class Screen:
    def __init__(self, app):
        self.app = app
        self.engine = app.engine
        self.console = app.console

    def run(self):
        raise NotImplementedError
