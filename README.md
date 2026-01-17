# WireGuard Config Generator (sites)

Kleines Flask-Tool zum Erzeugen von WireGuard-Server- und Client-Konfigurationen.

Starten:

1. Virtuelle Umgebung erstellen und Abhängigkeiten installieren:

   pip install -r requirements.txt

2. App starten:

   python3 app.py

Features:
- Form zum Erstellen eines neuen Tunnels (Name, externes Subnetz, optionaler Endpoint)
- Automatische Erzeugung eines X25519 Key-Pairs für Server + Peer
- Zuweisung eines freien /30 aus `10.200.200.0/24` (keine Überschneidungen)
- Zuweisung eines Listen-Ports beginnend bei `51820`; der Generator berücksichtigt bereits laufende WireGuard-Interfaces (via `wg`) und vergibt den nächsthöheren freien Port
- Erzeugte Konfigurationen können als Dateien heruntergeladen werden

API: Eine kleine REST-API ist verfügbar (geschützt per API-Key). Setze die Umgebungsvariable `WG_API_KEY` oder ändere den Standardwert in `app.py`.

Server-Konfigurationen: Die generierte Server-Config wird in das übergeordnete Verzeichnis (z.B. `/etc/wireguard/`) geschrieben und die App versucht, sie mit `wg-quick up <config>` zu starten. Stelle sicher, dass der Prozess die notwendigen Rechte hat (root) und dass `wg-quick` installiert ist.

Web UI: Auf der Detailseite eines Tunnels kannst du Start, Stop, Edit und Delete ausführen.

API Erweiterungen: Es gibt Endpunkte zum Auslesen/Ändern der Config, Start/Stop und Löschen von Tunnels (siehe `api_reference.md`).


Annahmen / Hinweise:
- Das Tool nutzt `cryptography` zur Key-Generierung (X25519). Kein Aufruf von externen `wg`-Tools erforderlich.
- Externes Subnetz wird in alle seine Host-IPs expandiert und als `/32` zu den `AllowedIPs` des Peers hinzugefügt.
- SNAT-Mapping `--to-source` wird auf die Server-IP gesetzt, das `-s 185.14.93.10/32` bleibt standardmäßig.

Wenn du Änderungen an Verhalten / IP-Adressregeln brauchst, sag Bescheid (z.B. andere Basis-Range, andere SNAT-Regel, zusätzliche Validierungen).

# API Reference

## Authentication 🔒
- All API endpoints require an API key.
- Provide it via HTTP header: `X-API-Key: <your-key>` or as query parameter `?api_key=<your-key>`.
- Set the key with environment variable `WG_API_KEY` (default: `change-this-api-key`).

---

## Endpoints & Examples (with cURL) 🚀

> Replace `http://localhost:8000` with your host and set `X-API-Key` header on all requests.

### 1) List tunnels
- GET /api/tunnels
- Auth: required
- Response: 200 OK — JSON array

cURL example:

```bash
curl -H "X-API-Key: mykey" \
  http://localhost:8000/api/tunnels
```

---

### Traffic stats endpoints

These endpoints provide current WG transfer counters, a short-term live throughput estimate (bytes/sec) and cumulative transferred bytes tracked by the service.

- GET /api/tunnels/{id}/stats
  - Query param: `sample_ms` (optional) short sampling window in ms for live estimation (default 500)
  - Returns JSON with: `current_rx`, `current_tx` (bytes), `live_rx_bps`, `live_tx_bps` (bytes/sec), `cumulative_rx`, `cumulative_tx`, `last_seen`.

cURL example (get stats, 1s sampling):

```bash
curl -H "X-API-Key: mykey" \
  "http://localhost:8000/api/tunnels/1/stats?sample_ms=1000"
```

Sample response:

```json
{
  "interface": "my-tunnel",
  "peer_pub": "...",
  "current_rx": 123456,
  "current_tx": 654321,
  "live_rx_bps": 1024.5,
  "live_tx_bps": 512.3,
  "cumulative_rx": 9876543,
  "cumulative_tx": 3456789,
  "last_seen": "2026-01-17T12:34:56.789"
}
```

- POST /api/tunnels/{id}/stats/reset
  - Resets the stored cumulative counters to zero and sets `last_counters` to the current `wg` counter snapshot.

cURL example (reset counters):

```bash
curl -X POST -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1/stats/reset
```

Sample response:

```json
{ "reset": true, "last_counters": { "rx": 123456, "tx": 654321 } }
```

---

### 2) Get tunnel details
- GET /api/tunnels/{id}
- Auth: required
- Response: 200 OK or 404 if not found
- Body: JSON object (same fields as list single tunnel)

Sample response (200):

```json
[
  {
    "id": 1,
    "name": "my-tunnel",
    "created": "2026-01-17T12:00:00",
    "external_subnet": "185.14.93.80/28",
    "allocated_subnet": "10.200.200.0/30",
    "server_ip": "10.200.200.1",
    "listen_port": 51820,
    "server_pub": "...",
    "peer_pub": "...",
    "peer_ip": "10.200.200.2",
    "endpoint": "185.14.93.8:51880",
    "wg_started": true,
    "wg_start_msg": "started"
  }
]
```

---

### 2) Get tunnel details
- GET /api/tunnels/{id}
- Auth: required

cURL example:

```bash
curl -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1
```

Sample response (200): same object as list entry.

---

### 3) Create tunnel
- POST /api/tunnels
- Auth: required
- Content-Type: application/json
- Body fields:
  - `name` (optional)
  - `external_subnet` (required, CIDR) e.g. `185.14.93.80/28`
  - `endpoint` (optional) e.g. `185.14.93.8:51880`

cURL example:

```bash
curl -X POST -H "X-API-Key: mykey" -H "Content-Type: application/json" \
  -d '{"name":"my-tunnel","external_subnet":"185.14.93.80/28","endpoint":"185.14.93.8:51880"}' \
  http://localhost:8000/api/tunnels
```

Sample response (201): JSON of created tunnel (non-sensitive fields), plus `wg_started` and `wg_start_msg`.

---

### 4) Download server config
- GET /api/tunnels/{id}/download/server
- Auth: required
- Returns: Attachment (WireGuard server config)

cURL example (save to file):

```bash
curl -H "X-API-Key: mykey" \
  http://localhost:8000/api/tunnels/1/download/server -o my-tunnel-server.conf
```

### 5) Download client config
- GET /api/tunnels/{id}/download/client
- Auth: required

cURL example (save):

```bash
curl -H "X-API-Key: mykey" \
  http://localhost:8000/api/tunnels/1/download/client -o my-tunnel-client.conf
```

---

### 6) Get server config (raw)
- GET /api/tunnels/{id}/config
- Auth: required
- Returns: text/plain body with server config

cURL example:

```bash
curl -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1/config
```

---

### 7) Update server config or tunnel fields
- PUT /api/tunnels/{id}
- Auth: required
- Content-Type: application/json

Two main modes:
1) Replace raw config text

Body example (replace config and restart):

```json
{
  "config": "[Interface]\nAddress = 10.200.200.1/32\nPrivateKey = <...>\nListenPort = 51820\n...",
  "restart": true
}
```

cURL example:

```bash
curl -X PUT -H "X-API-Key: mykey" -H "Content-Type: application/json" \
  -d @config_payload.json \
  http://localhost:8000/api/tunnels/1
```

2) Edit metadata (regenerate config)

Body example (change name and endpoint, don't restart):

```json
{
  "name": "renamed-tunnel",
  "endpoint": "185.14.93.9:51880",
  "restart": false
}
```

Response (200): updated public tunnel info JSON.

---

### 8) Start tunnel
- POST /api/tunnels/{id}/start
- Auth: required
- Response: `{ "wg_started": true|false, "msg": "..." }`

cURL example:

```bash
curl -X POST -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1/start
```

### 9) Stop tunnel
- POST /api/tunnels/{id}/stop
- Auth: required
- Response: `{ "stopped": true|false, "msg": "..." }`

cURL example:

```bash
curl -X POST -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1/stop
```

---

### 10) Delete tunnel
- DELETE /api/tunnels/{id}
- Auth: required
- Behavior: stops interface (best-effort), deletes config file, removes tunnel from records
- Response: `200 OK { "deleted": true }`

cURL example:

```bash
curl -X DELETE -H "X-API-Key: mykey" http://localhost:8000/api/tunnels/1
```

---

## Errors & status codes ❗
- 401 Unauthorized — bad or missing API key
- 400 Bad Request — invalid input (invalid JSON, invalid CIDR, missing required field)
- 404 Not Found — tunnel id or config not found

Sample error response (JSON):

```json
{ "error": "invalid external_subnet" }
```