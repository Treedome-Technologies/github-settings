"""
policy

Loads and checks the policy: the TOML file holding every wanted value,
allowlist and switch github-settings uses. policy.example.toml is the schema:
a policy must have exactly its keys, with values of the same types. Only
[repo_for.LAYER] and [repos."OWNER/REPO"] tables may hold just part of the
[repo] table, since they change it for some repos.
"""

import re
import tomllib
from pathlib import Path
from typing import Any

######################################################################################
#                                      Globals                                       #
######################################################################################

# The schema, next to this package's checkout (the repo root).
EXAMPLE_PATH = Path(__file__).resolve().parents[2] / "policy.example.toml"

# Layers of [repo_for] that change [repo] for a kind of repo, applied in this
# order (later wins), before any [repos."OWNER/REPO"] table.
LAYERS = (
    "user",
    "organization",
    "public",
    "private",
    "user_public",
    "user_private",
    "organization_public",
    "organization_private",
)

# An OWNER/REPO name as GitHub allows it.
REPO_NAME = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")

# The loaded policy, set by load(); repo names under "repos" are lowercase.
POLICY: dict[str, Any] = {}

######################################################################################
#                                Functions / Classes                                 #
######################################################################################


def type_name(value: Any) -> str:
    """
    type_name

    Names a TOML value's type for messages.

    Args:
        value: A value read from TOML.

    Returns:
        str: "table", "array", "boolean", "integer", "string" or Python's name.
    """
    names = {dict: "table", list: "array", bool: "boolean", int: "integer"}
    return names.get(type(value), "string" if isinstance(value, str) else "other")


def check(want: Any, have: Any, path: str, partial: bool = False) -> list[str]:
    """
    check

    Compares a policy value with the example's, recursively.

    Args:
        want: The example's value.
        have: The policy's value.
        path (str): Dotted key path, for messages.
        partial (bool): Allow tables to leave keys out (override tables).

    Returns:
        list[str]: One "PATH: problem" line per offending key.
    """
    # Exact types: TOML booleans aren't integers here.
    if type(want) is not type(have):
        return [f"{path}: want {type_name(want)}, have {type_name(have)}"]
    if isinstance(want, dict):
        found = [f"{path}.{k}: unknown key" for k in have if k not in want]
        found += [f"{path}.{k}: missing" for k in want if k not in have and not partial]
        for key in want.keys() & have.keys():
            found += check(want[key], have[key], f"{path}.{key}", partial)
        return found
    if isinstance(want, list):
        # An empty example array is an array of strings (the allowlists).
        sample = want[0] if want else ""
        found = []
        for i, element in enumerate(have):
            found += check(sample, element, f"{path}[{i}]", partial)
        return found
    return []


def validate(data: dict[str, Any], example: dict[str, Any]) -> list[str]:
    """
    validate

    Checks a policy against the example: the same keys with the same types,
    where [repo_for.LAYER] and [repos."OWNER/REPO"] tables hold any part of
    [repo] ([repos] tables also `skip`).

    Args:
        data (dict): The policy as read.
        example (dict): policy.example.toml as read.

    Returns:
        list[str]: One line per offending key; empty when it's valid.
    """
    loose = ("repo_for", "repos")
    fixed = {k: v for k, v in example.items() if k not in loose}
    found = check(fixed, {k: v for k, v in data.items() if k not in loose}, "policy")
    found = [f.removeprefix("policy.") for f in found]
    repo = example.get("repo", {})
    layers = data.get("repo_for", {})
    if not isinstance(layers, dict):
        found.append(f"repo_for: want table, have {type_name(layers)}")
        layers = {}
    for name, layer in layers.items():
        if name not in LAYERS:
            found.append(f"repo_for.{name}: unknown key")
        else:
            found += check(repo, layer, f"repo_for.{name}", partial=True)
    overrides = data.get("repos", {})
    if not isinstance(overrides, dict):
        found.append(f"repos: want table, have {type_name(overrides)}")
        overrides = {}
    seen: set[str] = set()
    for name, table in overrides.items():
        where = f'repos."{name}"'
        if not REPO_NAME.fullmatch(name):
            found.append(f"{where}: not an OWNER/REPO name")
        if name.lower() in seen:
            found.append(f"{where}: given twice (names ignore case)")
        seen.add(name.lower())
        found += check(dict(repo, skip=False), table, where, partial=True)
    return found


def load(path: str | Path, example_path: str | Path = EXAMPLE_PATH) -> None:
    """
    load

    Reads and validates the policy, and makes it the one this run uses.

    Args:
        path (str | Path): The policy file.
        example_path (str | Path): The schema, policy.example.toml.

    Raises:
        SystemExit: Naming every offending key, or the file and why it can't
            be read.
    """
    example = tomllib.loads(Path(example_path).read_text(encoding="utf-8"))
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as err:
        raise SystemExit(f"policy {path}: can't read it ({err.strerror})") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as err:
        raise SystemExit(f"policy {path}: not valid TOML ({err})") from None
    if found := validate(data, example):
        raise SystemExit(
            f"policy {path}: refused; compare it with policy.example.toml:\n  "
            + "\n  ".join(found)
        )
    data["repos"] = {k.lower(): v for k, v in data.get("repos", {}).items()}
    data.setdefault("repo_for", {})
    POLICY.clear()
    POLICY.update(data)


def merge(base: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """
    merge

    Lays one table over another: tables merge key by key, anything else is
    replaced.

    Args:
        base (dict): The table underneath.
        change (dict): The values that replace base's.

    Returns:
        dict: A new table.
    """
    out = dict(base)
    for key, value in change.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = value
    return out


def override(repo: str) -> dict[str, Any]:
    """
    override

    The policy's [repos."OWNER/REPO"] table for a repo, names ignoring case.

    Args:
        repo (str): OWNER/REPO.

    Returns:
        dict: The table, or {} when there's none.
    """
    found: dict[str, Any] = POLICY["repos"].get(repo.lower(), {})
    return found


def for_repo(repo: str, is_public: bool, is_org: bool) -> dict[str, Any]:
    """
    for_repo

    Works out a repo's values: [repo], then the [repo_for] layers that match
    it in LAYERS order, then its own [repos."OWNER/REPO"] table.

    Args:
        repo (str): OWNER/REPO ("" for none).
        is_public (bool): Whether the repo is public.
        is_org (bool): Whether an organization owns it.

    Returns:
        dict: The [repo] table as it applies to this repo.
    """
    owner = "organization" if is_org else "user"
    visibility = "public" if is_public else "private"
    values: dict[str, Any] = POLICY["repo"]
    for layer in (owner, visibility, f"{owner}_{visibility}"):
        values = merge(values, POLICY["repo_for"].get(layer, {}))
    mine = {k: v for k, v in override(repo).items() if k != "skip"}
    return merge(values, mine)
