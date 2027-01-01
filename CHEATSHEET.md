# Jeton Router — шпаргалка

Jeton AX3000 Air, штатная OpenWrt 22.03.6 (261103). Полная документация — [README](README.md). Диагностика одного проблемного ПК — [Windows runbook](docs/windows-client-troubleshooting.md).

## 1. Вход и CLI (PowerShell)

```powershell
cd C:\projs\jeton
git pull
Set-Alias jeton (Resolve-Path .\jeton.cmd).Path
jeton --help
ssh admin@192.168.131.1
```

Алиас действует только в текущей сессии. Без него: `.\jeton.cmd domain list`. Требуются Python 3.8+ и Windows OpenSSH. На Linux/macOS: `python3 jeton.py`. SSH разрешить только из LAN; пароль и ключ хоста не публиковать.

```powershell
# Один раз: зависимости и пароль в Windows Credential Manager
py -3 -m pip install -r requirements-password.txt
jeton auth set-password
jeton auth status
# Только если нужно удалить сохранённый пароль
jeton auth clear-password
# Разовый вход без сохранённого пароля
jeton --interactive domain list
# Другие параметры подключения
jeton --router 192.168.131.1 --user admin --port 22 domain list
```

## 2. Домены через VPN

| Команда | Что делает |
| --- | --- |
| `jeton domain list` | Все домены |
| `jeton domain search discord` | Поиск подстроки |
| `jeton domain check chatgpt.com` | Запись, DNS роутера, ipset |
| `jeton domain add example.org` | Добавить один домен |
| `jeton domain add example.net --category tools` | Добавить в категорию |
| `jeton domain remove example.org` | Удалить точную запись из всех категорий |
| `jeton domain export` | Экспорт в `.local/vpn-domains.txt` |
| `jeton domain export "$HOME\Desktop\vpn-domains.txt"` | Экспорт по своему пути |

Категории: `game`, `video_music`, `social`, `communication`, `tools`, `other`. Можно передать HTTP(S) URL; добавляется hostname. Массовый импорт доменов пока не реализован. После изменений переподключить приложение; если нужно, очистить DNS-кэш Windows. `check` может пополнить динамический ipset, но не доказывает фактический маршрут.

## 3. IPv4/CIDR через VPN

```powershell
jeton ip list
jeton ip search 203.0.113
jeton ip check 203.0.113.42
jeton ip add 203.0.113.42
jeton ip add 198.51.100.0/24
jeton ip remove 203.0.113.42
jeton ip export
jeton ip export "$HOME\Desktop\vpn-ips.txt"
```

IP-whitelist должен быть включён в SmartVPN; CLI не переключает его сам. Адреса выше — примеры из сетей для документации. Одиночный IPv4 становится /32, CIDR должен быть каноническим. Экспорт по умолчанию: `.local/vpn-ips.txt`. Добавление одного IP/CIDR применяется точечно; удаление перестраивает штатный ipset. Не добавлять общие облачные диапазоны без оценки последствий.

## 4. Discord Voice

```powershell
jeton service status discord
jeton service enable discord
# Проверить новый звонок, затем снова status (счётчики)
jeton service status discord
# Опционально: сохранить уже работающий профиль и включить восстановление
jeton service persist discord
jeton service update discord
jeton service update discord --file .local/discord-ipv4.txt
# Остановить автовосстановление, runtime оставить
jeton service unpersist discord
# Полностью отключить профиль и автовосстановление
jeton service disable discord
```

Голосовой профиль подтверждён на устройстве 02.01.2027. Автовосстановление через procd каждые 30 с проверено на имитации; проверить реальный запуск и плановый reboot. `update` использует комплектный или переданный TXT, а не скачивает список автоматически. Правила только IPv4 UDP: голосовые подсети 50000–50100 и Cloudflare 19294–19344. Это не kill switch.

## 5. Установка и откат исправлений (с компьютера)

Не запускать все команды подряд. Только нужное действие, по LAN, предварительно сохранить backup и сверить [условия применимости](README.md). Авто-WAN отключать только если постоянный WAN без failover и автопоиска.

```powershell
$installer = ".\scripts\install-watchdog.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action Prepare
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action Install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action Rollback
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action FixDns
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action RollbackDns
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action AutoWanStatus
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action FixAutoWan
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action RollbackAutoWan
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -Action Diagnose
```

`Prepare` не меняет роутер. `Install` устанавливает watchdog, не все фиксы сразу. `Diagnose` собирает снимок без изменения настроек. При проблеме SCP см. README (старый клиент без `-O`, новый с `-O`). Backup watchdog: `/root/wg_endpoint_guard.jetfix.orig`; DNS: `/root/vpn_route_urlwhitelist.sh.bak`; Auto WAN: `/root/auto_wan.jetfix.orig`.

## 6. Диагностика в SSH роутера

Снимать до выключения/включения WG или перезагрузки.

```sh
date
uptime
wg show wg0
ifstatus wg0
ifstatus wan_1
ip -4 rule show
ip -4 route show table main
ip -4 route show table 101
iptables -t mangle -S VPN_DIVERT
iptables -t mangle -nvL VPN_DIVERT
ipset list -n
nslookup chatgpt.com 127.0.0.1
uci -q get auto_wan.auto_wan.enable
pidof auto_wan
sha256sum /usr/bin/wg_endpoint_guard
ps w | grep '[w]g_endpoint_guard'
ps w | grep '[j]eton-discord/guard.sh'
logread | grep -E 'wg_endpoint_guard|auto_wan|jeton-discord|dnsmasq' | tail -100
```

На исследованной конфигурации mark 0 → wg0; mark 0x3000 → WAN/table 101. Проверка маршрута по свежему A-адресу и захват: [Windows runbook](docs/windows-client-troubleshooting.md).

```sh
# Discord: два отдельных SSH-окна
tcpdump -nn -i wg0 'udp and (portrange 19294-19344 or portrange 50000-50100)'
tcpdump -nn -i wan1_4096 'udp and (portrange 19294-19344 or portrange 50000-50100)'
```

## 7. Если не работает только один Windows-клиент

```powershell
Get-DnsClientServerAddress -AddressFamily IPv4
nslookup chatgpt.com
nslookup chatgpt.com 192.168.131.1
curl.exe -4 --noproxy "*" -vI https://example.com
curl.exe -4 --noproxy "*" -vI https://chatgpt.com
Get-ChildItem Env: | Where-Object Name -Match 'proxy'
netsh winhttp show proxy
Get-Process | Where-Object ProcessName -Match 'zapret|winws|goodbyedpi|hiddify|sing-box|xray|clash|mihomo'
```

Сравнить с рабочим ПК и перейти к [пошаговой диагностике](docs/windows-client-troubleshooting.md). Не сбрасывать всю сеть, не отключать TLS-проверку, не перезапускать роутер до снятия данных.
