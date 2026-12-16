# ERKIN rules

Каталог наборов правил, списков сайтов ByeDPI и стратегий ByeDPI для [ERKIN](https://github.com/yulbax/ERKIN).
[English](README.md)

Приложение раз в сутки скачивает `catalog.json` из ветки `release` (ETag).

## Структура

| Путь | Содержимое |
|---|---|
| `groups.yaml` | Группы наборов: `<id>: {<язык>: <название>}`. Порядок в файле = порядок в приложении |
| `sets/<id>.yaml` | Набор правил |
| `lists/<id>.txt` | Собственный список доменов или CIDR, на него ссылается `list:` |
| `sites/<id>.yaml` | Список сайтов для проверки ByeDPI: `name`, `sites` (≤ 1000 доменов) |
| `site-order.txt` | Id списков сайтов в порядке приложения; должен содержать каждый файл из `sites/` |
| `strategies.txt` | Стратегии ByeDPI, по одной в строке (≤ 500); `{sni}` подставляется |
| `countries.yaml` | `<код ISO>: <категория geosite>` для правил по стране |

Id: `[a-z0-9]+(-[a-z0-9]+)*`, ≤ 48 символов, имя файла без расширения.

## Набор правил

| Ключ | Обязателен | Значение |
|---|---|---|
| `name` | да | ≤ 64 символов |
| `group` | да | id из `groups.yaml` |
| `target` | да | `vpn`, `direct`, `block`, `byedpi` |
| `author` | да | логин GitHub |
| `sources` | да | 1–8 источников без повторов |
| `description` | нет | `{<язык>: <текст>}`, ≤ 200 символов; при отсутствии языка берётся `en` |
| `page` | нет | https-адрес проекта-источника |
| `hidden` | нет | `true` скрывает набор из выбора; существующие правила продолжают работать |

Источник, один из:

| Форма | Значение |
|---|---|
| `url: <https-адрес>`, `kind: domain\|ipcidr` | Внешний список, текст или mihomo `.mrs` |
| `list: <id>`, `kind: domain\|ipcidr` | `lists/<id>.txt`: по одному домену (совпадает с поддоменами) или CIDR в строке, комментарии `#`, ≤ 200 000 записей |
| `geosite: <категория>` / `geoip: <код>` | Запись геобаз MetaCubeX |

```yaml
name: Telegram
group: services
target: vpn
author: yulbax
sources:
  - url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs
    kind: domain
  - url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs
    kind: ipcidr
```

## Ограничения

- Опубликованные id (наборов, списков сайтов, групп) не удаляются и не переименовываются; вместо этого `hidden: true`.
- Внешние источники: открытые, https.
- Issue и pull request можно писать на английском или русском.

## Проверка и публикация

- `python scripts/build.py check` (нужен `pyyaml`) запускается на каждый pull request.
- При push в `main` workflow Publish собирает `catalog.json` (≤ 512 КиБ), переводит `lists/` в `.mrs` через mihomo и выкладывает оба в `release`.

## Лицензия

[CC0 1.0](LICENSE). Списки по ссылкам остаются под своими лицензиями.
