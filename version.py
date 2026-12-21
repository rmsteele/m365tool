#!/usr/bin/env python3
"""m365tool version information.

Format: Major.Minor.Patch.Build, where Build is YYDDD (YY = year, DDD = day of the year), e.g. 0.1.0.26355 =
built December 21, 2026. Major.Minor.Patch is set by hand below when releasing. The build number is automatic:
each deploy runs `python3 version.py stamp`, which writes today's YYDDD into the BUILD file (not in git, like any
build output). If BUILD is missing, the date of the newest program file is used instead.
Dates are taken in our own time zone (US Central; M365TOOL_TZ changes it), as on the PCs that build our other tools.
"""
import datetime as dt, json, os, sys
from zoneinfo import ZoneInfo

# Main version number - update this by hand when releasing
MAJOR, MINOR, PATCH = 0, 1, 0

PRODUCT = "m365tool"
COMPANY = "The Steele Group"
DESCRIPTION = "Microsoft 365 security monitoring for MSPs"
LICENSE = "License: test version, no license needed"

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_FILE = os.path.join(HERE, "BUILD")
TZ = ZoneInfo(os.environ.get("M365TOOL_TZ", "America/Chicago"))


def build_number(day):
    """26355 for December 21, 2026."""
    return int(day.strftime("%y") + f"{day.timetuple().tm_yday:03d}")


def parse_build_date(n):
    """Turns a YYDDD build number into a date, or None if it isn't one."""
    if not 10000 <= n <= 99999:
        return None
    year, doy = 2000 + n // 1000, n % 1000
    days = 366 if (year % 4 == 0 and year % 100 != 0) or year % 400 == 0 else 365
    return dt.date(year, 1, 1) + dt.timedelta(days=doy - 1) if 1 <= doy <= days else None


def _newest_source():
    t = max(os.path.getmtime(os.path.join(HERE, f)) for f in os.listdir(HERE) if f.endswith((".py", ".ps1")))
    return dt.datetime.fromtimestamp(t, TZ).date()


def _read_build():
    try:
        with open(BUILD_FILE) as fh:
            n = int(json.load(fh)["build"])
        if parse_build_date(n):
            return n
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return build_number(_newest_source())


BUILD = _read_build()
BUILD_DATE = parse_build_date(BUILD)
SHORT = f"{MAJOR}.{MINOR}.{PATCH}"
FULL = f"{SHORT}.{BUILD}"
COPYRIGHT = f"© {BUILD_DATE.year if BUILD_DATE else dt.datetime.now(TZ).year} {COMPANY}"


def display_version():
    """'Version 0.1.0 (Build 26355)'"""
    return f"Version {SHORT} (Build {BUILD})"


def display_build_date():
    """'Built on December 21, 2026'"""
    return f"Built on {BUILD_DATE:%B} {BUILD_DATE.day}, {BUILD_DATE.year}" if BUILD_DATE else "Build date unknown"


def release_name():
    """'m365tool-v0.1.0-Build26355'"""
    return f"{PRODUCT}-v{SHORT}-Build{BUILD}"


def stamp():
    today = dt.datetime.now(TZ)
    n = build_number(today.date())
    with open(BUILD_FILE, "w") as fh:
        json.dump({"build": n, "stamped": today.isoformat(timespec="seconds"), "version": f"{SHORT}.{n}"}, fh)
        fh.write("\n")
    return n


if __name__ == "__main__":
    if sys.argv[1:] == ["stamp"]:
        n = stamp()
        print(f"{PRODUCT}-v{SHORT}-Build{n}")
    else:
        print(f"{release_name()}  ({display_build_date()})")
