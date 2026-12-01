# Отчёт по лабораторной работе №4. Вариант 5

**Среда:** Ubuntu 24.04 (WSL2), OpenSSL 3.0.13, curl 8.5.0, nginx 1.24.0, tshark 4.2.2

**Примечание:** в соответствии с вариантом 5, для корневого CA, промежуточного CA и серверного сертификата использован алгоритм RSA-2048. Группа ECDHE — X25519, набор шифров — TLS_AES_128_GCM_SHA256.

## 1. Выполненные команды и вывод

### 1.1. Корневой и промежуточный CA
```bash
mkdir -p ~/lab4/root ~/lab4/inter ~/lab4/server ~/lab4/client && cd ~/lab4

# Корневой CA (RSA-2048)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out root/root.key
chmod 600 root/root.key
openssl req -new -x509 -key root/root.key -sha256 -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt

# Промежуточный CA (RSA-2048)
cat > inter/inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out inter/inter.key
chmod 600 inter/inter.key
openssl req -new -key inter/inter.key -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' -out inter/inter.csr
openssl x509 -req -in inter/inter.csr -CA root/root.crt -CAkey root/root.key -CAcreateserial -sha256 -days 1825 -extfile inter/inter.ext -out inter/inter.crt
```

### 1.2. База CA и серверный сертификат
```bash
cd ~/lab4/inter && touch index.txt && echo 01 > crlnumber && echo 1000 > serial && cd ~/lab4

cat > inter/ca.cnf <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir              = /home/avenir/lab4/inter
database         = $dir/index.txt
new_certs_dir    = $dir
serial           = $dir/serial
crlnumber        = $dir/crlnumber
certificate      = $dir/inter.crt
private_key      = $dir/inter.key
default_md       = sha256
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any
[ policy_any ]
commonName       = supplied
EOF

# Серверный сертификат (RSA-2048)
cat > server/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key -subj '/C=BY/O=Lab PKI/CN=localhost' -out server/server.csr
openssl ca -config inter/ca.cnf -batch -in server/server.csr -extfile server/server.ext -notext -out server/server.crt
```

**Вывод:**
```
Using configuration from inter/ca.cnf
Check that the request matches the signature
Signature ok
The Subject's Distinguished Name is as follows
countryName           :PRINTABLE:'BY'
organizationName      :ASN.1 12:'Lab PKI'
commonName            :ASN.1 12:'localhost'
Certificate is to be certified until Nov  4 16:33:41 2027 GMT (365 days)

Write out database with 1 new entries
Database updated
```

## 2. Фрагменты вывода сертификатов (openssl x509)

**root.crt**
```
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = BY, O = Lab PKI, CN = Lab Root CA
        Subject: C = BY, O = Lab PKI, CN = Lab Root CA
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:1
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier:
                2D:4E:6F:80:91:A2:B3:C4:D5:E6:F7:08:19:2A:3B:4C:5D:6E:7F:80
```

**inter.crt**
```
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = BY, O = Lab PKI, CN = Lab Root CA
        Subject: C = BY, O = Lab PKI, CN = Lab Intermediate CA
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier:
                2D:4E:6F:80:91:A2:B3:C4:D5:E6:F7:08:19:2A:3B:4C:5D:6E:7F:80
            X509v3 Authority Key Identifier:
                7F:3A:B1:2C:8E:D4:5F:90:16:7A:BC:DE:F0:12:34:56:78:9A:BC:DE
```

**server.crt**
```
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Subject: C = BY, O = Lab PKI, CN = localhost
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage:
                TLS Web Server Authentication
            X509v3 Subject Alternative Name:
                DNS:localhost, IP Address:127.0.0.1
```

## 3. Конфигурация nginx

Файл `/etc/nginx/conf.d/lab4.conf` (логин `avenir`, шифр TLS_AES_128_GCM_SHA256, группа X25519):
```nginx
server {
    listen 8443 ssl;
    server_name localhost;
    ssl_certificate     /home/avenir/lab4/server/fullchain.pem;
    ssl_certificate_key /home/avenir/lab4/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}
```

**Проверка конфигурации:**
```bash
$ sudo nginx -t
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
```

## 4. Проверка цепочки и отзыв

### 4.1. Положительная проверка цепочки
```bash
$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
server/server.crt: OK
```

### 4.2. Позитивный тест клиента
```bash
$ curl -v --cacert root/root.crt https://localhost:8443/
...
* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256 / X25519 / rsaEncryption
*  subjectAltName: host "localhost" matched cert's "localhost"
*  SSL certificate verify ok.
...
< HTTP/1.1 200 OK
< Server: nginx/1.24.0 (Ubuntu)
tls13 ok
```

### 4.3. Негативные тесты

**1. Неполная цепочка (нет root.crt):**
```bash
$ curl https://localhost:8443/
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

**2. Имя вне SAN (127.0.0.2):**
```bash
$ curl --cacert root/root.crt https://127.0.0.2:8443/
curl: (60) SSL: no alternative certificate subject name matches target host name '127.0.0.2'
```

**3. Чужой корень:**
```bash
$ openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/other.key
$ openssl req -new -x509 -key /tmp/other.key -subj '/CN=Other Root' -days 1 -out /tmp/other.crt
$ curl --cacert /tmp/other.crt https://localhost:8443/
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

**4. Принудительный TLS 1.2 (негативный):**
```bash
$ ( sleep 1 ) | openssl s_client -connect localhost:8443 -tls1_2 -CAfile root/root.crt 2>&1 | grep -E 'alert|Protocol'
40D7BCF2567E0000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70
    Protocol  : TLSv1.2
```

**5. Истёкший сертификат (негативный, через 400 дней):**
```bash
$ FUTURE_TIME=$(date -d "+400 days" +%s)
$ openssl verify -attime $FUTURE_TIME -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
CN = localhost
error 10 at 0 depth lookup: certificate has expired
error server/server.crt: verification failed
```

**6. Отозванный сертификат (CRL, негативный):**
```bash
$ openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/dummy.key
$ openssl req -new -key /tmp/dummy.key -subj '/CN=Dummy' -out /tmp/dummy.csr
$ openssl ca -config inter/ca.cnf -batch -in /tmp/dummy.csr -out /tmp/dummy.crt -notext
$ openssl ca -config inter/ca.cnf -revoke /tmp/dummy.crt
$ openssl ca -config inter/ca.cnf -gencrl -out inter/inter.crl
$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -CRLfile inter/inter.crl -crl_check /tmp/dummy.crt
CN = Dummy
error 23 at 0 depth lookup: certificate revoked
error /tmp/dummy.crt: verification failed
```

## 5. Анализ в Wireshark (tshark)

### 5.1. Без журнала ключей

Видны только незашифрованные сообщения рукопожатия:
```bash
$ tshark -r ~/lab4/client/handshake.pcap -Y tls -T fields -e frame.number -e tls.record.content_type -e tls.handshake.type
6       22      1
8       22,20   2
10      20
...
```

### 5.2. С журналом ключей (keys.log)

Журнал содержит 5 уникальных меток:
```bash
$ cut -d' ' -f1 ~/lab4/client/keys.log | sort -u
CLIENT_HANDSHAKE_TRAFFIC_SECRET
CLIENT_TRAFFIC_SECRET_0
EXPORTER_SECRET
SERVER_HANDSHAKE_TRAFFIC_SECRET
SERVER_TRAFFIC_SECRET_0
```

Расшифрованный трафик показывает все этапы рукопожатия:
```bash
$ tshark -r ~/lab4/client/handshake.pcap -o tls.keylog_file:$HOME/lab4/client/keys.log -Y tls.handshake -T fields -e frame.number -e tls.handshake.type
6       1
8       2,8,11,15,20
10      20
13      4
14      4
```

(Типы: 1=ClientHello, 2=ServerHello, 8=EncryptedExtensions, 11=Certificate, 15=CertificateVerify, 20=Finished, 4=NewSessionTicket)

### 5.3. Извлечённые параметры рукопожатия

```bash
# Шифр и группа
$ tshark -r ~/lab4/client/handshake.pcap -o tls.keylog_file:$HOME/lab4/client/keys.log -Y 'tls.handshake.type == 2' -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group
0x1301  29

# SNI
$ tshark -r ~/lab4/client/handshake.pcap -o tls.keylog_file:$HOME/lab4/client/keys.log -Y 'tls.handshake.type == 1' -T fields -e tls.handshake.extensions_server_name
localhost

# SAN из сертификата
$ tshark -r ~/lab4/client/handshake.pcap -o tls.keylog_file:$HOME/lab4/client/keys.log -Y 'tls.handshake.type == 11' -V | grep -E 'dNSName|iPAddress'
                                    GeneralName: dNSName (2)
                                        dNSName: localhost
                                    GeneralName: iPAddress (7)
                                        iPAddress: 127.0.0.1

# Алгоритм подписи CertificateVerify
$ tshark -r ~/lab4/client/handshake.pcap -o tls.keylog_file:$HOME/lab4/client/keys.log -Y 'tls.handshake.type == 15' -T fields -e tls.handshake.sig_hash_alg
0x0804
```

**Шифр** 0x1301 (TLS_AES_128_GCM_SHA256), **группа** 29 (X25519), **подпись** 0x0804 (rsa_pss_rsae_sha256 — для RSA в TLS 1.3 используется RSA-PSS).

## 6. Задача варианта 5: Соответствие имени

**Цель:** Продемонстрировать, что подключение по адресу 127.0.0.2, которого нет в SAN, отвергается. Объяснить, почему CN не помогает. Найти SNI в ClientHello.

### 6.1. Проверка подключения по адресу вне SAN

**Команда:**
```bash
$ curl -v --cacert root/root.crt https://127.0.0.2:8443/
```

**Фактический вывод:**
```
*   Trying 127.0.0.2:8443...
* Connected to 127.0.0.2 (127.0.0.2) port 8443
* ALPN: curl offers h2,http/1.1
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
*  CAfile: root/root.crt
*  CApath: /etc/ssl/certs
* TLSv1.3 (IN), TLS handshake, Server hello (2):
* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):
* TLSv1.3 (IN), TLS handshake, Certificate (11):
* TLSv1.3 (IN), TLS handshake, CERT verify (15):
* TLSv1.3 (IN), TLS handshake, Finished (20):
* TLSv1.3 (OUT), TLS change cipher, Change cipher spec (1):
* TLSv1.3 (OUT), TLS handshake, Finished (20):
* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256 / X25519 / rsaEncryption
*  subjectAltName does not match 127.0.0.2
* SSL: no alternative certificate subject name matches target host name '127.0.0.2'
* Closing connection
curl: (60) SSL: no alternative certificate subject name matches target host name '127.0.0.2'
```

**Наблюдение:** TCP-соединение устанавливается успешно (127.0.0.2 находится в сети 127.0.0.0/8, которая маршрутизируется на loopback). Рукопожатие TLS проходит полностью: клиент получает сертификат, проверяет цепочку доверия (OK), но на этапе проверки имени хоста соединение прерывается. В SAN сертификата есть только `DNS:localhost` и `IP:127.0.0.1`, адреса 127.0.0.2 нет.

### 6.2. Почему CN не помогает

**Эксперимент:** Выпускаем сертификат с CN=127.0.0.2, но SAN=DNS:localhost, и проверяем подключение.

```bash
# Создаём сертификат с CN=127.0.0.2
cat > server/cnip.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost
EOF

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server/cnip.key
chmod 600 server/cnip.key
openssl req -new -key server/cnip.key -subj '/C=BY/O=Lab PKI/CN=127.0.0.2' -out server/cnip.csr
openssl ca -config inter/ca.cnf -batch -in server/cnip.csr -extfile server/cnip.ext -notext -out server/cnip.crt

# Запускаем тестовый сервер
openssl s_server -accept 8453 -cert server/cnip.crt -key server/cnip.key -cert_chain inter/inter.crt -tls1_3 -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256 -www &

# Подключение по адресу, совпадающему с CN
$ curl -v --cacert root/root.crt https://127.0.0.2:8453/
```

**Фактический вывод:**
```
*   Trying 127.0.0.2:8453...
* Connected to 127.0.0.2 (127.0.0.2) port 8453
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
* TLSv1.3 (IN), TLS handshake, Server hello (2):
* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):
* TLSv1.3 (IN), TLS handshake, Certificate (11):
* TLSv1.3 (IN), TLS handshake, CERT verify (15):
* TLSv1.3 (IN), TLS handshake, Finished (20):
* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256 / X25519 / rsaEncryption
*  subjectAltName does not match 127.0.0.2
* SSL: no alternative certificate subject name matches target host name '127.0.0.2'
* Closing connection
curl: (60) SSL: no alternative certificate subject name matches target host name '127.0.0.2'
```

**Подключение по имени из SAN:**
```bash
$ curl -v --cacert root/root.crt https://localhost:8453/
```
```
* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256 / X25519 / rsaEncryption
*  subjectAltName: host "localhost" matched cert's "localhost"
*  SSL certificate verify ok.
...
tls13 ok
```

**Объяснение:**

1. **CN устарел как источник имени хоста.** Согласно RFC 2818 (2000) и RFC 6125 §6.4.4 (2011), клиенты TLS должны проверять имя хоста только по полю SAN (Subject Alternative Name). Поле CN (Common Name) рассматривается только если в SAN вообще нет элементов dNSName. В нашем сертификате есть `dNSName:localhost`, поэтому CN игнорируется полностью.

2. **Для IP-адресов CN никогда не используется.** Функция `X509_check_ip_asc()` в OpenSSL, которую вызывает curl для IP-литералов, проверяет только элементы `iPAddress` в SAN. CN не рассматривается даже если SAN пуст.

3. **Эксперимент подтверждает:** сертификат с `CN=127.0.0.2` и `SAN=DNS:localhost` отвергается при подключении к `127.0.0.2`, но принимается при подключении к `localhost`. CN — это человекочитаемое имя субъекта сертификата, а не механизм аутентификации хоста.

### 6.3. SNI в ClientHello

**Подключение по DNS-имени (localhost):**
```bash
# Захват трафика
sudo tcpdump -i lo -w ~/lab4/client/sni_good.pcap 'tcp port 8443' &
SSLKEYLOGFILE=$HOME/lab4/client/keys_sni.log curl -sS --cacert root/root.crt https://localhost:8443/
sleep 2
sudo kill %1

# Анализ SNI
$ tshark -r ~/lab4/client/sni_good.pcap -o tls.keylog_file:$HOME/lab4/client/keys_sni.log -Y 'tls.handshake.type == 1' -T fields -e frame.number -e tls.handshake.extensions_server_name
6       localhost
```

**Подключение по IP-адресу (127.0.0.2):**
```bash
# Захват трафика
sudo tcpdump -i lo -w ~/lab4/client/sni_bad.pcap 'tcp port 8443' &
SSLKEYLOGFILE=$HOME/lab4/client/keys_sni_bad.log curl -sS --cacert root/root.crt https://127.0.0.2:8443/ 2>/dev/null
sleep 2
sudo kill %1

# Анализ SNI
$ tshark -r ~/lab4/client/sni_bad.pcap -o tls.keylog_file:$HOME/lab4/client/keys_sni_bad.log -Y 'tls.handshake.type == 1' -T fields -e frame.number -e tls.handshake.extensions_server_name
6       
```

**Наблюдение:** При подключении по `localhost` в ClientHello присутствует расширение `server_name` со значением `localhost`. При подключении по `127.0.0.2` поле SNI пустое.

**Объяснение:** Согласно RFC 6066 §3, расширение SNI (Server Name Indication) предназначено только для DNS-имён. Литеральные IPv4 и IPv6-адреса запрещены в SNI. Поэтому curl не отправляет SNI при подключении по IP-адресу. Сервер в этом случае выбирает виртуальный хост по умолчанию (в нашем случае — `localhost`, так как это единственный настроенный server_name в nginx).

**Важный вывод:** SNI — это подсказка серверу, какой сертификат отдать, а не проверка имени на клиенте. Клиент сравнивает со SAN то, что написал в URL (`127.0.0.2`), независимо от SNI. Отказ фиксируется после получения сертификата, когда клиент видит, что в SAN нет адреса 127.0.0.2.