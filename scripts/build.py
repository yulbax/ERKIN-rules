#!/usr/bin/env python3
import argparse
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/yulbax/ERKIN-rules/release"

ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_ID = 48
LANGUAGE = re.compile(r"^[a-z]{2}$")
AUTHOR = re.compile(r"^[A-Za-z0-9](-?[A-Za-z0-9]){0,38}$")
DOMAIN = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
GEOSITE = re.compile(r"^[a-z0-9][a-z0-9!@_.:-]{0,63}$")
GEOIP = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
COUNTRY = re.compile(r"^[A-Z]{2}$")
STRATEGY = re.compile(r"^[A-Za-z0-9 +,:.=/_-]*(\{sni\}[A-Za-z0-9 +,:.=/_-]*)*$")

TARGETS = {"vpn", "direct", "block", "byedpi"}
KINDS = {"domain", "ipcidr"}
BOOLEANS = {"true": True, "false": False}

MAX_NAME = 64
MAX_DESCRIPTION = 200
MAX_URL = 2048
MAX_DOMAIN = 253
MAX_SOURCES = 8
MAX_SITES = 1000
MAX_LIST_ENTRIES = 200_000
MAX_STRATEGY = 512
MAX_STRATEGIES = 500
MAX_CATALOG_BYTES = 512 * 1024

SET_KEYS = {"name", "group", "target", "author", "sources", "description", "page", "hidden"}
SET_REQUIRED = {"name", "group", "target", "author", "sources"}
SOURCE_KINDS = ("url", "list", "geosite", "geoip")
SITE_KEYS = {"name", "sites"}


UNREADABLE = object()


class Problems:
    def __init__(self):
        self.items = []

    def add(self, where, message):
        self.items.append(f"{where}: {message}")

    def __bool__(self):
        return bool(self.items)


class StrictLoader(yaml.BaseLoader):
    pass


def construct_mapping(loader, node, deep=False):
    keys = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in keys:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        keys.add(key)
    return yaml.BaseLoader.construct_mapping(loader, node, deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)


def load_yaml(path, problems):
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=StrictLoader)
    except (yaml.YAMLError, UnicodeDecodeError) as error:
        problems.add(rel(path), f"cannot be read: {error}")
        return UNREADABLE


def rel(path):
    return str(path.relative_to(ROOT))


def is_text(value, limit):
    return isinstance(value, str) and 0 < len(value.strip()) == len(value) <= limit and "\n" not in value


def is_https(value):
    return isinstance(value, str) and len(value) <= MAX_URL and re.fullmatch(r"https://[^\s/]+(/\S*)?", value) is not None


def domain(value):
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if len(text) <= MAX_DOMAIN and DOMAIN.match(text) else None


def entries_of(folder, suffix, problems):
    found = {}
    directory = ROOT / folder
    if not directory.is_dir():
        return found
    for path in sorted(directory.iterdir()):
        stem = path.name[: -len(suffix)] if path.name.endswith(suffix) else None
        if stem is None or not path.is_file():
            problems.add(rel(path), f"only <id>{suffix} files belong in {folder}/")
        elif not ID.match(stem) or len(stem) > MAX_ID:
            problems.add(rel(path), f"id must be lowercase letters, digits and dashes, at most {MAX_ID} characters")
        else:
            found[stem] = path
    return found


def localized(value, where, field, problems, need_english):
    if not isinstance(value, dict) or not value:
        problems.add(where, f"{field} must map language codes to text")
        return None
    result = {}
    for language, text in value.items():
        if not LANGUAGE.match(language):
            problems.add(where, f"{field}: {language!r} is not a two-letter language code")
        elif not is_text(text, MAX_DESCRIPTION):
            problems.add(where, f"{field}.{language}: text must be one line of at most {MAX_DESCRIPTION} characters")
        else:
            result[language] = text
    if need_english and "en" not in value:
        problems.add(where, f"{field} needs an en entry")
    return dict(sorted(result.items()))


def read_groups(problems):
    path = ROOT / "groups.yaml"
    data = load_yaml(path, problems)
    if data is UNREADABLE:
        return []
    if not isinstance(data, dict) or not data:
        problems.add(rel(path), "must map group ids to their names")
        return []
    groups = []
    for group_id, names in data.items():
        if not ID.match(group_id) or len(group_id) > MAX_ID:
            problems.add(rel(path), f"{group_id!r} is not a valid id")
            continue
        names = localized(names, rel(path), group_id, problems, need_english=True)
        if names:
            groups.append({"id": group_id, "names": names})
    return groups


def read_source(source, where, problems):
    if not isinstance(source, dict):
        problems.add(where, "every source must be a mapping")
        return None
    kinds = [key for key in SOURCE_KINDS if key in source]
    extra = set(source) - set(SOURCE_KINDS) - {"kind"}
    if len(kinds) != 1 or extra:
        problems.add(where, "a source has exactly one of url, list, geosite, geoip, and kind for url and list")
        return None
    key = kinds[0]
    value = source[key]
    kind = source.get("kind")
    if key in ("url", "list"):
        if kind not in KINDS:
            problems.add(where, f"{key} source needs kind: domain or kind: ipcidr")
            return None
        if key == "url" and not is_https(value):
            problems.add(where, f"url must be an https link: {value!r}")
            return None
        if key == "list" and not (isinstance(value, str) and ID.match(value)):
            problems.add(where, f"list must name a file in lists/ without .txt: {value!r}")
            return None
        return {key: value, "kind": kind}
    if kind is not None:
        problems.add(where, f"{key} source takes no kind")
        return None
    pattern = GEOSITE if key == "geosite" else GEOIP
    if not (isinstance(value, str) and pattern.match(value)):
        problems.add(where, f"{key} code {value!r} is not valid")
        return None
    return {key: value}


def read_set(set_id, path, group_ids, problems):
    where = rel(path)
    data = load_yaml(path, problems)
    if data is UNREADABLE:
        return None
    if not isinstance(data, dict):
        problems.add(where, "must be a mapping")
        return None
    unknown = set(data) - SET_KEYS
    missing = SET_REQUIRED - set(data)
    if unknown:
        problems.add(where, f"unknown fields: {', '.join(sorted(unknown))}")
    if missing:
        problems.add(where, f"missing fields: {', '.join(sorted(missing))}")
        return None
    entry = {"id": set_id}
    if is_text(data["name"], MAX_NAME):
        entry["name"] = data["name"]
    else:
        problems.add(where, f"name must be one line of at most {MAX_NAME} characters")
    if data["group"] in group_ids:
        entry["group"] = data["group"]
    else:
        problems.add(where, f"group {data['group']!r} is not in groups.yaml")
    if data["target"] in TARGETS:
        entry["target"] = data["target"]
    else:
        problems.add(where, f"target must be one of {', '.join(sorted(TARGETS))}")
    if isinstance(data["author"], str) and AUTHOR.match(data["author"]):
        entry["author"] = data["author"]
    else:
        problems.add(where, "author must be a GitHub login")
    if "description" in data:
        description = localized(data["description"], where, "description", problems, need_english=False)
        if description:
            entry["description"] = description
    if "page" in data:
        if is_https(data["page"]):
            entry["page"] = data["page"]
        else:
            problems.add(where, "page must be an https link")
    if "hidden" in data:
        if data["hidden"] in BOOLEANS:
            if BOOLEANS[data["hidden"]]:
                entry["hidden"] = True
        else:
            problems.add(where, "hidden must be true or false")
    sources = data["sources"]
    if not isinstance(sources, list) or not 0 < len(sources) <= MAX_SOURCES:
        problems.add(where, f"sources must list 1 to {MAX_SOURCES} sources")
        return None
    parsed = [read_source(source, where, problems) for source in sources]
    if None in parsed:
        return None
    if len({json.dumps(source, sort_keys=True) for source in parsed}) != len(parsed):
        problems.add(where, "sources repeat")
    entry["sources"] = parsed
    return entry if len(entry) >= len(SET_REQUIRED) + 1 else None


def read_list(path, kind, problems):
    where = rel(path)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        problems.add(where, "must be UTF-8 text")
        return []
    entries = []
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if kind == "domain":
            value = domain(line)
            if value is None:
                problems.add(f"{where}:{number}", f"{line!r} is not a domain")
                continue
        else:
            try:
                value = str(ipaddress.ip_network(line, strict=True))
            except ValueError:
                problems.add(f"{where}:{number}", f"{line!r} is not an IP network")
                continue
        entries.append(value)
    entries = sorted(set(entries))
    if not entries:
        problems.add(where, "has no entries")
    if len(entries) > MAX_LIST_ENTRIES:
        problems.add(where, f"has more than {MAX_LIST_ENTRIES} entries")
    return entries


def read_lists(sets, problems):
    files = entries_of("lists", ".txt", problems)
    kinds = {}
    for entry in sets:
        for source in entry["sources"]:
            name = source.get("list")
            if name is None:
                continue
            if name not in files:
                problems.add(f"sets/{entry['id']}.yaml", f"lists/{name}.txt does not exist")
            elif kinds.setdefault(name, source["kind"]) != source["kind"]:
                problems.add(f"lists/{name}.txt", "is used with different kinds")
    for name, path in files.items():
        if name not in kinds:
            problems.add(rel(path), "no set uses this list")
    return {name: (kinds[name], read_list(files[name], kinds[name], problems)) for name in kinds if name in files}


def read_site_list(list_id, path, problems):
    where = rel(path)
    data = load_yaml(path, problems)
    if data is UNREADABLE:
        return None
    if not isinstance(data, dict) or set(data) != SITE_KEYS:
        problems.add(where, "needs exactly the fields name and sites")
        return None
    if not is_text(data["name"], MAX_NAME):
        problems.add(where, f"name must be one line of at most {MAX_NAME} characters")
        return None
    sites = data["sites"]
    if not isinstance(sites, list) or not 0 < len(sites) <= MAX_SITES:
        problems.add(where, f"sites must list 1 to {MAX_SITES} domains")
        return None
    normalized = []
    for site in sites:
        value = domain(site)
        if value is None:
            problems.add(where, f"{site!r} is not a domain")
        elif value in normalized:
            problems.add(where, f"{value} repeats")
        else:
            normalized.append(value)
    return {"id": list_id, "name": data["name"], "sites": normalized}


def read_strategies(problems):
    path = ROOT / "strategies.txt"
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    strategies = []
    for number, line in enumerate(lines, start=1):
        if not line:
            continue
        if len(line) > MAX_STRATEGY or not STRATEGY.match(line):
            problems.add(f"strategies.txt:{number}", "uses characters outside ByeDPI arguments or is too long")
        elif line in strategies:
            problems.add(f"strategies.txt:{number}", "repeats an earlier strategy")
        else:
            strategies.append(line)
    if not 0 < len(strategies) <= MAX_STRATEGIES:
        problems.add("strategies.txt", f"must hold 1 to {MAX_STRATEGIES} strategies")
    return strategies


def read_site_order(ids, problems):
    path = ROOT / "site-order.txt"
    order = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        entry = line.strip()
        if not entry:
            continue
        if entry not in ids:
            problems.add(f"site-order.txt:{number}", f"{entry!r} is not a file in sites/")
        elif entry in order:
            problems.add(f"site-order.txt:{number}", f"{entry!r} is listed twice")
        else:
            order.append(entry)
    for missing in sorted(set(ids) - set(order)):
        problems.add("site-order.txt", f"{missing!r} from sites/ needs a line here")
    return order


def read_countries(problems):
    path = ROOT / "countries.yaml"
    data = load_yaml(path, problems)
    if data is UNREADABLE:
        return {}
    if not isinstance(data, dict):
        problems.add(rel(path), "must map country codes to geosite categories")
        return {}
    countries = {}
    for code, category in data.items():
        if not COUNTRY.match(code):
            problems.add(rel(path), f"{code!r} is not an uppercase two-letter country code")
        elif not (isinstance(category, str) and GEOSITE.match(category)):
            problems.add(rel(path), f"{code}: {category!r} is not a geosite category")
        else:
            countries[code] = category
    return dict(sorted(countries.items()))


def read_revision(problems):
    result = subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True, text=True)
    stamp = result.stdout.strip()
    if result.returncode != 0 or not stamp.isdigit():
        problems.add("revision", "needs the git history of the catalog: the last commit time is the revision")
        return 0
    return int(stamp)


def check_previous(catalog, previous, problems):
    if catalog["revision"] < previous.get("revision", 0):
        problems.add("revision", f"{catalog['revision']} is older than the published {previous['revision']}")
    for field in ("groups", "ruleSets", "siteLists"):
        now = {entry["id"] for entry in catalog[field]}
        for entry in previous.get(field, []):
            if entry.get("id") not in now:
                problems.add(field, f"{entry.get('id')!r} was published and cannot be removed or renamed; set hidden: true instead")


def read_catalog(base_url, previous, problems):
    groups = read_groups(problems)
    group_ids = {group["id"] for group in groups}
    sets = [read_set(set_id, path, group_ids, problems) for set_id, path in entries_of("sets", ".yaml", problems).items()]
    sets = [entry for entry in sets if entry is not None]
    lists = read_lists(sets, problems)
    for entry in sets:
        entry["sources"] = [
            {"url": f"{base_url}/lists/{source['list']}.mrs", "kind": source["kind"]} if "list" in source else source
            for source in entry["sources"]
        ]
    site_files = entries_of("sites", ".yaml", problems)
    order = read_site_order(site_files, problems)
    sites = [read_site_list(list_id, site_files[list_id], problems) for list_id in order]
    catalog = {
        "revision": read_revision(problems),
        "groups": groups,
        "ruleSets": sets,
        "siteLists": [entry for entry in sites if entry is not None],
        "strategies": read_strategies(problems),
        "countries": read_countries(problems),
    }
    if previous is not None:
        check_previous(catalog, previous, problems)
    return catalog, lists


def encode(catalog):
    return json.dumps(catalog, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def convert(mihomo, kind, entries, target):
    lines = [f"+.{entry}" for entry in entries] if kind == "domain" else entries
    with tempfile.NamedTemporaryFile("w", suffix=".txt", encoding="utf-8", delete=False) as text:
        text.write("\n".join(lines) + "\n")
    try:
        subprocess.run([mihomo, "convert-ruleset", kind, "text", text.name, str(target)], check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"mihomo could not convert {target.name}: {error.stderr.strip() or error.stdout.strip()}")
    finally:
        Path(text.name).unlink()


def main():
    parser = argparse.ArgumentParser(description="Check the ERKIN rules catalog and build its release files.")
    parser.add_argument("command", choices=("check", "build"))
    parser.add_argument("--previous", type=Path, help="catalog.json published before, to keep its ids")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="where the release branch is served from")
    parser.add_argument("--out", type=Path, help="build: folder for catalog.json and lists/")
    parser.add_argument("--mihomo", help="build: mihomo binary that converts own lists to .mrs")
    args = parser.parse_args()

    previous = None
    if args.previous is not None and args.previous.exists() and args.previous.stat().st_size:
        previous = json.loads(args.previous.read_text(encoding="utf-8"))
    problems = Problems()
    catalog, lists = read_catalog(args.base_url.rstrip("/"), previous, problems)
    encoded = encode(catalog)
    if len(encoded) > MAX_CATALOG_BYTES:
        problems.add("catalog.json", f"would be {len(encoded)} bytes, the limit is {MAX_CATALOG_BYTES}")
    if problems:
        print("\n".join(problems.items), file=sys.stderr)
        raise SystemExit(f"{len(problems.items)} problem(s) found")

    if args.command == "build":
        if args.out is None:
            raise SystemExit("build needs --out")
        if lists and args.mihomo is None:
            raise SystemExit("build needs --mihomo to convert lists/")
        (args.out / "lists").mkdir(parents=True, exist_ok=True)
        for name, (kind, entries) in sorted(lists.items()):
            convert(args.mihomo, kind, entries, args.out / "lists" / f"{name}.mrs")
        (args.out / "catalog.json").write_bytes(encoded)

    print(
        f"{len(catalog['ruleSets'])} rule sets in {len(catalog['groups'])} groups, {len(lists)} own lists, "
        f"{len(catalog['siteLists'])} site lists, {len(catalog['strategies'])} strategies, "
        f"{len(catalog['countries'])} countries, {len(encoded)} bytes"
    )


if __name__ == "__main__":
    main()
