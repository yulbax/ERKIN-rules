# ERKIN rules

Catalog of rule sets, ByeDPI site lists and ByeDPI strategies for [ERKIN](https://github.com/yulbax/ERKIN).
[Русская версия](README.ru.md)

The app fetches `catalog.json` from the `release` branch once a day (ETag). `revision` is the time of the last commit; the app ignores a catalog older than the one it ships with.

## Layout

| Path | Content |
|---|---|
| `groups.yaml` | Rule set groups: `<id>: {<lang>: <name>}`. File order = app order |
| `sets/<id>.yaml` | Rule set |
| `lists/<id>.txt` | Own domain or CIDR list, referenced by `list:` |
| `sites/<id>.yaml` | ByeDPI test site list: `name`, `sites` (≤ 1000 domains) |
| `site-order.txt` | Site list ids in app order; must list every file in `sites/` |
| `strategies.txt` | ByeDPI strategies, one per line (≤ 500); `{sni}` is substituted |
| `countries.yaml` | `<ISO code>: <geosite category>` for country rules |

Ids: `[a-z0-9]+(-[a-z0-9]+)*`, ≤ 48 chars, the file name without extension.

## Rule set

| Key | Required | Value |
|---|---|---|
| `name` | yes | ≤ 64 chars |
| `group` | yes | id from `groups.yaml` |
| `target` | yes | `vpn`, `direct`, `block`, `byedpi` |
| `author` | yes | GitHub login |
| `sources` | yes | 1–8 sources, no duplicates |
| `description` | no | `{<lang>: <text>}`, ≤ 200 chars; `en` is the fallback |
| `page` | no | https URL of the source project |
| `hidden` | no | `true` hides the set from the picker; existing rules keep working |

Source, one of:

| Form | Meaning |
|---|---|
| `url: <https URL>`, `kind: domain\|ipcidr` | Remote list, text or mihomo `.mrs` |
| `list: <id>`, `kind: domain\|ipcidr` | `lists/<id>.txt`: one domain (matches subdomains) or CIDR per line, `#` comments, ≤ 200 000 entries |
| `geosite: <category>` / `geoip: <code>` | Entry of the MetaCubeX geo databases |

```yaml
name: Telegram
group: services
target: vpn
author: yulbax
sources:
  - geosite: telegram
  - geoip: telegram
```

The app shows every set as a preset in its group. Sets made of `geosite` / `geoip` only need the geo databases; lists are downloaded when the preset is picked.

## Constraints

- Published ids (sets, site lists, groups) are never removed or renamed; use `hidden: true`.
- Remote sources: public, https.
- Issues and pull requests may be written in English or Russian.

## Check and publish

- `python scripts/build.py check` (requires `pyyaml`) runs on every pull request.
- On push to `main`, the Publish workflow builds `catalog.json` (≤ 512 KiB), converts `lists/` to `.mrs` with mihomo and pushes both to `release`.

## License

[CC0 1.0](LICENSE). Linked lists keep their own licenses.
