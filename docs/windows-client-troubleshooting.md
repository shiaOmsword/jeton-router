# Windows: обычные сайты работают, VPN-whitelist — нет

**Сценарий 02.01.2027:** ещё один ПК не открывает сайты из белого списка; direct работает. DNS-кэш и переподключение кабеля уже проверялись. На прежнем ноутбуке были остатки zapret/winws/WinDivert, Hiddify и переменные HTTP(S)_PROXY, но причина нового инцидента пока не установлена. Сначала отличить проблему DNS/маршрута от локального перехвата TLS/UDP. Один проблемный клиент не доказывает, что роутер исправен для него (например, возможен per-client offload или conntrack).

## 1. Снимок на проблемном и рабочем ПК

В PowerShell, без изменений настроек. Пример VPN-домена — chatgpt.com, direct-контроль — example.com, если действительно вне списка.

```powershell
Get-NetIPConfiguration
Get-DnsClientServerAddress -AddressFamily IPv4
nslookup chatgpt.com
nslookup chatgpt.com 192.168.131.1
curl.exe -4 --noproxy "*" -vI https://example.com
curl.exe -4 --noproxy "*" -vI https://chatgpt.com
```

Нужен фактический IP, к которому curl попытался подключиться (Trying/Connected), результат TCP/TLS и HTTP. HTTP 403 сам по себе не означает сломанный маршрут: TLS уже установлен. Не применять `-k` и не отключать проверку сертификатов. Если default DNS отличается от роутера, проверить DHCP/ручной DNS, браузерный Secure DNS/DoH, локальный VPN. При сравнении учесть IPv6: curl -4 исключает его только для данного теста.

## 2. Выявить остатки клиентских прокси и VPN

```powershell
Get-ChildItem Env: | Where-Object Name -Match 'proxy'
netsh winhttp show proxy
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
    Select-Object ProxyEnable, ProxyServer, AutoConfigURL
Get-Process | Where-Object ProcessName -Match 'zapret|winws|goodbyedpi|hiddify|sing-box|xray|clash|mihomo'
Get-CimInstance Win32_Service | Where-Object {
    $_.Name -match 'zapret|winws|goodbyedpi|windivert|hiddify|sing-box|xray|clash|mihomo' -or
    $_.PathName -match 'zapret|winws|goodbyedpi|windivert|hiddify|sing-box|xray|clash|mihomo'
} | Select-Object Name, State, PathName
Get-CimInstance Win32_SystemDriver | Where-Object Name -Match 'windivert|wintun' |
    Select-Object Name, State, PathName
```

WinHTTP Direct не исключает браузерный/системный прокси, PAC, environment variables, TUN и пакетный перехват. Не публиковать пароли из proxy URL; замаскировать логины и секреты. Если переменные заданы, проверить постоянные области:

```powershell
foreach ($scope in 'User','Machine') {
    foreach ($name in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
        $value = [Environment]::GetEnvironmentVariable($name, $scope)
        if ($value) { "$scope ${name}: configured" }
    }
}
```

Если обнаружен старый неработающий localhost proxy, только в текущем PowerShell можно временно удалить его переменные; `curl --noproxy "*"` и так обходит прокси для своего запроса.

```powershell
Remove-Item Env:HTTP_PROXY,Env:HTTPS_PROXY,Env:ALL_PROXY -ErrorAction SilentlyContinue
```

Если обнаружен Running сервис zapret и он в этом тесте не нужен, выполнить **из PowerShell администратора**, не удаляя сервис:

```powershell
Stop-Service -Name zapret
Get-Process winws -ErrorAction SilentlyContinue
```

Если winws остался, сначала определить из какого комплекта он запущен; завершать только подтверждённый конфликтующий экземпляр. Hiddify/другой VPN корректно отключить в самом клиенте, включая TUN. Повторить curl; если не помогло, восстановить исходные нужные настройки (например, `Start-Service -Name zapret`, если он был запущен). Не удалять WinDivert/Wintun вслепую: драйвер может использоваться другим приложением.

В браузере проверить расширения proxy/VPN, настройки системного proxy и Secure DNS/DoH. Для теста отключить DoH и использовать DNS роутера, затем вернуть нужную настройку, если она не причина. Если curl работает, а браузеры нет — локализовать браузерные настройки, не перепрошивать роутер.

## 3. Исключить DNS, проверить свежий IP

DNS-запрос именно к роутеру важен: он способен заполнить динамический ipset, поэтому первый снимок желательно сделать до дополнительных запросов. Из CLI проверить домен:

```powershell
jeton domain check chatgpt.com
```

Подставить актуальный A-адрес из резолва роутера, **не исторический IP из старого лога**. Проверить на обеих машинах с одним и тем же IP:

```powershell
$ip = Read-Host "IPv4 из ответа DNS роутера"
Find-NetRoute -RemoteIPAddress $ip
curl.exe -4 --noproxy "*" --resolve "chatgpt.com:443:$ip" -vI https://chatgpt.com
```

При прямой локальной маршрутизации ожидается интерфейс LAN и шлюз 192.168.131.1. Это доказывает только передачу к Jeton, а не egress из роутера. Если forced-IP тест заработал после DNS-запроса, сравнить исходный IP curl с фактическим ipset и DNS/DoH; не считать автоматически доказанным один механизм.

## 4. Доказать, где теряется трафик

На роутере по SSH. Подставить тот же IPv4:

```sh
printf "IPv4 из ответа DNS роутера: "; read -r IP
ipset test vpn_urldomain "$IP"
ip -4 route get "$IP" mark 0
ip -4 route get "$IP" mark 0x3000
iptables -t mangle -nvL VPN_DIVERT
wg show wg0
```

В трёх отдельных SSH-сессиях, запустив захваты до нового запроса клиента:

```sh
tcpdump -nn -i br-lan 'host <CLIENT_LAN_IP> and host <CURRENT_IP> and tcp port 443'
tcpdump -nn -i wg0 'host <CURRENT_IP> and tcp port 443'
tcpdump -nn -i wan1_4096 'host <CURRENT_IP> and tcp port 443'
```

Обязательно заменить плейсхолдеры. WAN покажет прямые пакеты к адресу только если они не туннелированы. Внутренние пакеты VPN ожидаются на wg0; внешний зашифрованный туннель имеет другой адрес назначения. Сопоставлять время, TCP SYN/SYN-ACK и направление пакетов. NAT меняет source IP/port, а offload иногда скрывает пакеты в tcpdump. Не делать вывод исключительно из отсутствия пакетов в одном захвате.

| Наблюдение | Следующий шаг |
| --- | --- |
| nslookup к роутеру не отвечает | Проверить DNS/связность LAN; сравнить с рабочим ПК |
| DNS отвечает, но curl ходит на другой IP | Проверить DNS, кэш, DoH, proxy |
| curl напрямую работает, браузер нет | Проверить browser proxy/DoH/расширения |
| ПК использует TUN или чужой шлюз | Отключить лишний VPN для теста |
| Одинаковый IP, один ПК работает, второй получает TLS reset | Проверить локальный zapret/WinDivert/фильтрацию и захваты LAN |
| IP не в ipset и пакеты видны на WAN | Проверить включение whitelist и механизм DNS/ipset |
| IP в ipset, но трафик виден напрямую на WAN | Проверить policy routing, per-client offload/conntrack и vendor chain |
| Трафик на wg0 без ответов | Проверить VPN data plane, NAT, MTU и endpoint, не только handshake |
| Пакеты дошли обратно до LAN, TLS не проходит | Локальный фильтр/браузер/антивирус или TCP/TLS; собрать точный вывод |

До снятия снимка не перезапускать роутер, WG или DNS. Не делать полный сброс сети Windows, массовую очистку conntrack или отключение firewall. После установленной причины — точечный фикс и повтор исходного теста. Проверка внешнего IP произвольного сайта в split VPN не доказывает маршрут другого домена.
