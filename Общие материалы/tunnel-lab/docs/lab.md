# Изолированный стенд и демонстрация

## Нода

Используйте выделенную Linux VM и клиентские VM в закрытой сети с частной адресацией и без выхода в интернет. IP ноды выберите на закрытом интерфейсе. ВМ должна иметь /dev/net/tun и поддержку WireGuard. Пакеты и бинарники подготовьте заранее. Проверяйте версию Xray и его TUN-возможности по документации поставленной сборки. На ноде отключите forwarding IPv4/IPv6. Службы слушают только в выделенной VM, административный API и Stats API только на loopback. Установите `deploy/coursework-{openvpn,xray}.service` в /etc/systemd/system и `deploy/openvpn.conf` в /etc/coursework, затем выполните daemon-reload. Проверьте абсолютные пути к OpenVPN и Xray в unit-файлах.

В одном терминале на ноде запустите control plane по README. Используйте тот же секрет агента при его запуске. Создайте защищённую директорию /var/lib/coursework, ключ ноды WireGuard, интерфейс wglab с адресом 10.18.0.1/24 и портом 51820.

```sh
umask 077
wg genkey > /var/lib/coursework/wglab.key
wg pubkey < /var/lib/coursework/wglab.key
ip link add wglab type wireguard
ip address add 10.18.0.1/24 dev wglab
wg set wglab listen-port 51820 private-key /var/lib/coursework/wglab.key
ip link set wglab up
python -m agent.driver_openvpn /var/lib/coursework/openvpn
systemctl start coursework-openvpn.service
```

На ноде сгенерируйте серверный ключ Xray штатной командой `xray x25519`, затем задайте закрытый ключ в REALITY_PRIVATE_KEY, локальный RFC1918 адрес в REALITY_BIND, 16 hex-символов в REALITY_SHORT_ID, имя tls.lab.test в REALITY_NAME. Для Reality нужна своя локальная TLS-цель с TLS 1.3 на 127.0.0.1:9443 и именем tls.lab.test. Для обычной TLS-серии сделайте эту же цель доступной на порту 9443 закрытого интерфейса ноды. Для удачного прокси-запроса поднимите тестовый HTTP ресурс на 127.0.0.1:8088. Его можно запустить через `python -m http.server 8088 --bind 127.0.0.1 --directory /path/to/empty-lab-fixtures` с отдельной папкой контрольных файлов. Xray запускается после первой задачи, а маршрут внутри клиентского TUN доступен по http://10.77.0.10:8088. Конфигурация дополняется только выданными устройствами. Установка Runtime-параметров и проверка версии Xray остаются частью лабораторной приёмки.

```sh
umask 077
export AGENT_STATE=/var/lib/coursework AGENT_MODE=linux
python -m agent.main
```

## Выдача и импорт

1. На клиенте WireGuard создайте ключ через `wg genkey > wg.key` и передайте только stdout `wg pubkey < wg.key` в поле открытого материала. Для OpenVPN создайте ключ и CSR через `openssl req -new -newkey rsa:2048 -nodes -subj /CN=lab-client -keyout client.key -out client.csr` и передайте только CSR. У VLESS открытый материал не нужен.
2. Создайте устройство в панели, дождитесь `applied=active`. Сохраните JSON из «Данные доступа» как локальный файл с ограниченными правами. Для OpenVPN нужен выданный сертификат, доступный после ACK. Для WireGuard нужен опубликованный открытый ключ ноды. Для Reality нужны данные X25519 для клиента и short ID ноды.
3. Подготовьте профиль командой `python -m clients.profile PROTOCOL DEVICE_ID NODE_IP access.json OUTPUT`. Для WG используйте `--private-key-file wg.key --server-key NODE_WG_PUBLIC`, для OpenVPN — `--private-key-file client.key`, для VLESS — `--server-key REALITY_CLIENT_KEY --short-id SHORT_ID`. Сверьте справку для названий протоколов. Профили и файлы доступа храните на клиенте. Импортируйте профиль через desktop или CLI. Linux-движкам нужны сетевые права.

## Сценарий защиты, 10 минут

| Время | Действие | Доказательство |
|---|---|---|
| 0–2 мин | Войти, создать пользователя и устройство WG | Панель и аудит, время постановки задачи |
| 2–4 мин | Импорт профиля Desktop, ping 10.18.0.1, второй peer | Рукопожатие и доступ к ноде, отсутствие связи между peers |
| 4–6 мин | CLI подключает VLESS, запрос к 10.77.0.10:8088, показать PCAP | Ответ fixture, таблица ClientHello |
| 6–8 мин | CLI подключает OpenVPN, ping 10.8.0.1 | Эталон сертификата, status v3 и счётчик |
| 8–10 мин | Превысить квоту, затем отозвать отдельное устройство | Блок на ноде, отзыв ≤60 с по замеру, записи аудита |

Демонстрацию готовят заранее на отдельных профилях. Для квоты снимите начальный отсчёт, передайте известный объём контрольного файла, дождитесь публикации счётчика, зафиксируйте прекращение трафика. Для отзыва фиксируйте время запроса и время отказа повторной попытки. Реальные таймеры, интерфейсы, журналы и PCAP приложите после прогона. Компонентный тест WireGuard в namespace запускается из корня: `sudo bash tests/netns_wireguard.sh`. Нужны iproute2, ping, wg и поддержка kernel module.