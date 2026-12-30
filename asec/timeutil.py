"""Time handling. Records are in UTC; rules are read in the engagement's zone."""

import datetime as dt
import zoneinfo

from .errors import AsecError

UTC = dt.timezone.utc


def now_utc():
    return dt.datetime.now(UTC).replace(microsecond=0)


def iso(moment):
    """An aware datetime as `2027-01-05T14:03:00Z`."""
    if moment.tzinfo is None:
        raise ValueError("a naive datetime has no place in a record")
    return moment.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    moment = dt.datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError(f"{text!r} has no time zone")
    return moment.astimezone(UTC)


def zone(name):
    """The named IANA time zone, or an error that says how to get its data."""
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        raise AsecError(
            f"time zone {name!r} is not known on this machine. Use an IANA name such as "
            "Europe/London; on Windows, install the tzdata package for Python."
        ) from None
