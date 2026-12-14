# Сторонние компоненты

| Файлы | Исходники | Лицензия |
| --- | --- | --- |
| `bin/amneziawg-go` | [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tags) | [MIT](licenses/amneziawg-go.txt) |
| `bin/awg`, `bin/awg-quick` | [amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools/tags) | [GPL-2.0](licenses/GPL-2.0.txt) |
| `bin/wg`, `bin/wg-quick` | [wireguard-tools](https://git.zx2c4.com/wireguard-tools/refs/tags) | [GPL-2.0](licenses/GPL-2.0.txt) |

Для воспроизведения каждой поставки возьмите исходники из тегов, указанных
в заметках к соответствующему выпуску. В Linux версии компонентов также
выводят `bin/amneziawg-go --version`, `bin/awg --version` и `bin/wg --version`.
Скрипт [обновления AmneziaWG](scripts/update-amnezia.py) описывает команды
сборки из официальных тегов. Скрипт `bin/resolvconf` входит в код плагина.
