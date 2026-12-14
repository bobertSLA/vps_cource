# Управление сетевым трафиком

Учебный сервис одной ноды. Роли, допущения и доказательства описаны в `docs/`. Выбран рабочий вариант A с OpenVPN, дневной квотой и адресацией 10.8.0.0/24.

## Локальный стенд с файловыми драйверами

Задайте в `.env` три независимых случайных значения длиной от 16 символов: `ADMIN_PASSWORD`, `JWT_SECRET`, `AGENT_TOKEN`. Команда запуска:

```sh
docker compose up --build
```

Панель доступна на http://127.0.0.1:8080. Пользователь `admin`. Создайте пользователя и VLESS-устройство, дождитесь `applied=active`, отзовите и дождитесь `applied=revoked`. Статус означает применение задачи локальным драйвером. Сетевая передача в этом режиме отсутствует.

Без Docker экспортируйте те же переменные в двух терминалах и запустите `python -m control.http` и `python -m agent.main`. Python 3.11+ и OpenSSL нужны для полного набора доступных локальных тестов. При необходимости задайте путь к исполняемому файлу через `OPENSSL`. Команды проверки:

```sh
python -m unittest discover -v
python -m compileall -q control agent clients tests tools
```

## Изолированный Linux-стенд

Инструкция установки, профилей и приёмки находится в [docs/lab.md](docs/lab.md). Образ Compose обслуживает режим с файловыми драйверами. Для сетевого режима нужны Linux, WireGuard, OpenVPN 2.6, OpenSSL, Xray со встроенным TUN и systemd. Утилита DPI требует tshark с JA4.

## Клиенты

```sh
python -m clients.desktop
python -m clients.cli check wireguard wg-lab.conf
python -m clients.cli connect openvpn sample.ovpn
python -m clients.cli status 1
```

CLI и desktop импортируют доверенный профиль из локального файла. Для подключения используют установленные системные движки. Для API-статуса задайте `LAB_API_TOKEN` с действующим JWT и при необходимости `CONTROL_URL`. Предпочтителен токен viewer. Десктоп требует Python с Tk. Проверка импорта запускается без VPN-движков. Для подготовки файла профиля выполните `python -m clients.profile --help`.

## Документы

- [Решения и исходные данные](docs/decisions.md)
- [Архитектура и формулы](docs/architecture.md)
- [Контракты интеграции](docs/contracts.md)
- [OpenAPI](docs/api.yaml)
- [Карта заглушек](docs/stubs.md)
- [Методика DPI](docs/dpi-report.md)
- [Приёмка и демонстрация](docs/lab.md)
- [Результаты проверок](docs/verification.md)