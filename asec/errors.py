"""Errors whose messages are written for the person running the tool."""


class AsecError(Exception):
    """Base class. The message is safe and useful to show as is."""


class InvalidTarget(AsecError):
    """A target string that the toolkit will not pass to any tool."""


class InvalidEngagement(AsecError):
    """An engagement file that fails validation.

    `problems` lists every problem found, each with the place it occurs.
    """

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class AuditError(AsecError):
    """The audit log is damaged, or could not be written."""


class WorkspaceError(AsecError):
    """The workspace is missing, misplaced or malformed."""


class RegistryError(AsecError):
    """The tool registry is malformed or names something it does not hold."""


class InstallError(AsecError):
    """A tool could not be installed or did not match its pin."""
