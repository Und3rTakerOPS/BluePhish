# BluePhish

## 1) Scopo del progetto
BluePhish e un laboratorio locale di Security Awareness progettato per simulare campagne phishing in un ambiente controllato e analizzare il comportamento utente in modo etico e tracciabile.

Questo progetto e pensato per:
- training interno autorizzato
- misurazione del rischio umano
- debriefing strutturato con metriche pratiche

Limiti etici:
- usare solo in ambienti autorizzati
- non coinvolgere utenti reali senza approvazione esplicita e copertura policy
- non impersonare brand esterni (per esempio Google o Microsoft)

## 2) Quick Start (Windows PowerShell)

1. Attiva il virtual environment.
```powershell
.\myenv\Scripts\Activate.ps1
```

2. Imposta almeno il token admin.
```powershell
$env:PHISHING_ADMIN_TOKEN = "imposta-un-token-admin-forte"
```

3. Avvia l'applicazione.
```powershell
python BluePhish.py
```

4. Avvia il server dal menu CLI (opzione 1), poi apri:
- /training-login?id=alice&scenario=cloud
- /admin-login
- /admin

## 3) Funzionalita principali
- invio campagna phishing simulata (con modalita SMTP reale opzionale)
- flusso training etico con scenari e azioni utente
- dashboard admin con metriche rischio e comportamento
- export report in JSON e CSV
- endpoint osservabilita runtime: /health e /metrics
- gestione dati privacy-by-design
- hardening su autenticazione admin e gestione sessioni

## 4) Stato sicurezza e affidabilita

### 4.1 Protezione credenziali
- le password non vengono mai salvate in chiaro
- viene salvata solo la lunghezza password (password_len)
- gli username sono pseudonimizzati prima dello storage

### 4.2 Sicurezza accesso admin
- token admin caricato da variabile ambiente
- confronto token constant-time
- endpoint dedicato login admin con protezione CSRF
- cookie sessione admin HttpOnly
- endpoint logout dedicato
- rate limiting admin persistente
- audit accessi admin (success/failure + dettagli)

### 4.3 Hardening HTTP
- Cache-Control: no-store
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY
- Referrer-Policy: no-referrer
- Content-Security-Policy di base
- enforcement dimensione massima payload POST con HTTP 413

### 4.4 Integrita dati e privacy
- normalizzazione user_id con trusted flag
- IP mascherato nella telemetria salvata
- retention automatica con purge
- rollback esplicito in caso di errore transazionale DB

### 4.5 Scalabilita dashboard
- filtro temporale dashboard eseguito via SQL
- limiti lato DB su click/login per ridurre consumo memoria

### 4.6 Resilienza invio SMTP
- timeout SMTP configurabile
- retry configurabili con backoff incrementale
- classificazione errori temporanei/permanenti nei log strutturati

### 4.7 Stabilita runtime
- shutdown server pulito con gestione KeyboardInterrupt
- logging esplicito per stop richiesto e stop completato

## 5) Panoramica architettura
- BluePhish.py: entrypoint CLI, orchestrazione e factory componenti
- server_http.py: handler/routing HTTP, flussi admin, rendering dashboard
- app_config.py: parsing environment, caricamento dotenv, validazione runtime
- analytics_engine.py: metriche comportamentali e anomalie
- reporter_engine.py: generazione report e orchestrazione export
- export_utils.py: helper scrittura JSON e CSV
- structured_logging.py: logging strutturato JSONL
- db_backfill.py: backfill/migrazione username_hash a batch
- server_support.py: ThreadingTCPServer e AdminGuard

## 6) Requisiti
- Windows, Linux o macOS
- Python 3.11+
- virtual environment consigliato

Note:
- il core applicativo usa componenti standard library Python
- tool quality usati in CI/local: ruff e mypy

## 7) Configurazione ambiente

Variabili ambiente supportate:
- PHISHING_ADMIN_TOKEN: token login admin
- PHISHING_DB_PATH: path SQLite (default: awareness.db)
- PHISHING_RETENTION_DAYS: retention in giorni (default: 90)
- PHISHING_MAX_POST_BODY_BYTES: dimensione massima body POST (default: 16384, range 1024..1048576)
- PHISHING_SESSION_TTL_MINUTES: TTL sessione admin (default: 20, range 1..1440)
- PHISHING_COOKIE_SECURE: true/false, abilita Secure sui cookie
- PHISHING_ETHICAL_MODE: true/false, default true; disabilita /login e /auth legacy se true
- PHISHING_LOG_FILE: path file log strutturato (default: awareness.log)
- PHISHING_LOG_LEVEL: livello logging (default: INFO)
- PHISHING_MIGRATION_BATCH_SIZE: batch size migrazione (default: 1000, range 100..50000)
- PHISHING_SMTP_TIMEOUT_SECONDS: timeout SMTP (default: 10, range 3..120)
- PHISHING_SMTP_MAX_RETRIES: massimo retry SMTP (default: 3, range 1..5)
- PHISHING_SMTP_RETRY_BACKOFF_SECONDS: backoff base retry SMTP (default: 2, range 0..10)

Esempio sessione corrente PowerShell:
```powershell
$env:PHISHING_ADMIN_TOKEN = "imposta-un-token-admin-forte"
$env:PHISHING_DB_PATH = "awareness.db"
$env:PHISHING_RETENTION_DAYS = "90"
$env:PHISHING_MAX_POST_BODY_BYTES = "16384"
$env:PHISHING_SESSION_TTL_MINUTES = "20"
$env:PHISHING_COOKIE_SECURE = "false"
$env:PHISHING_ETHICAL_MODE = "true"
$env:PHISHING_SMTP_TIMEOUT_SECONDS = "10"
$env:PHISHING_SMTP_MAX_RETRIES = "3"
$env:PHISHING_SMTP_RETRY_BACKOFF_SECONDS = "2"
```

Esempio persistente utente PowerShell:
```powershell
setx PHISHING_ADMIN_TOKEN "imposta-un-token-admin-forte"
setx PHISHING_DB_PATH "awareness.db"
setx PHISHING_RETENTION_DAYS "90"
setx PHISHING_MAX_POST_BODY_BYTES "16384"
setx PHISHING_SESSION_TTL_MINUTES "20"
setx PHISHING_COOKIE_SECURE "false"
setx PHISHING_ETHICAL_MODE "true"
setx PHISHING_SMTP_TIMEOUT_SECONDS "10"
setx PHISHING_SMTP_MAX_RETRIES "3"
setx PHISHING_SMTP_RETRY_BACKOFF_SECONDS "2"
```

Comportamento default:
- il file .env viene caricato automaticamente se presente
- se PHISHING_ADMIN_TOKEN non e impostato, il login admin non e disponibile

## 8) Menu CLI

Opzioni menu principale:
1. Start local server
2. Send email campaign (simulated)
3. Generate report
4. Security analysis
5. Exit

## 9) Endpoint HTTP

Con server attivo su 127.0.0.1:8080:
- / (home)
- /health
- /metrics
- /admin-login
- /admin
- /admin-logout
- /training-login?id=alice&scenario=cloud
- /training-auth?id=alice&scenario=cloud (POST)

Endpoint legacy disponibili solo se PHISHING_ETHICAL_MODE=false:
- /login?id=alice
- /auth?id=alice (POST)

Scenari training supportati:
- cloud
- mail
- documents

## 10) Flusso demo consigliato
1. Imposta PHISHING_ADMIN_TOKEN.
2. Avvia app e server.
3. Genera un evento training su /training-login.
4. Completa azione training su /training-auth.
5. Autenticati su /admin-login e apri /admin.
6. Esegui Security analysis e Generate report dal menu CLI.

## 11) Database e modello dati

Database principale:
- awareness.db (o valore PHISHING_DB_PATH)

Tabelle principali:
- clicks
- logins
- admin_access_audit
- admin_rate_limit

Modello privacy login:
- username_hash usato come identificatore analytics
- username mantenuto per compatibilita ma salvato pseudonimizzato
- password sempre redatta ([REDACTED] o vuota nei flussi training)

Retention e privacy:
- purge automatica all'avvio secondo retention policy
- IP mascherato nelle superfici di report
- trusted flag per separare input affidabile da input manipolabile

## 12) Report e analytics

Metriche principali:
- total click events
- total login events
- unique clicked users
- unique compromised users
- click rate percentage
- compromise rate percentage
- top IP list
- behavior anomalies
- total training actions
- training risk by user
- training risk by department
- training continue rate percentage

Export disponibili:
- report.json
- training_report.csv
- clicks_report.csv
- logins_report.csv

La dashboard admin supporta:
- filtri temporali: all, 7d, 30d, custom
- visualizzazione filtro attivo
- metriche e tabelle filtrate

## 13) Test e quality gate

Stato test corrente:
- 22 test automatici (unit + integrazione)

Esecuzione test locale:
```powershell
python -m unittest -v
```

GitHub Actions CI:
- workflow: .github/workflows/ci.yml
- trigger: push e pull_request
- matrice Python: 3.11, 3.12, 3.13

Quality gate CI:
- ruff check .
- mypy app_config.py server_support.py structured_logging.py db_backfill.py export_utils.py
- python -m unittest -v

Replica quality gate locale:
```powershell
python -m ruff check .
python -m mypy app_config.py server_support.py structured_logging.py db_backfill.py export_utils.py
python -m unittest -v
```

## 14) Troubleshooting

1. Login admin fallisce
- verifica PHISHING_ADMIN_TOKEN
- usa /admin-login
- se sei rate-limited, attendi la finestra di retry

2. Porta 8080 gia occupata
- modifica Config.port
- termina il processo che usa la porta

3. Errori test Windows con lock file SQLite
- evita di cancellare file SQLite con connessioni aperte
- rilancia da shell pulita

4. Dashboard senza dati
- con PHISHING_ETHICAL_MODE=true usa /training-login e /training-auth
- /login e /auth sono bloccati in modalita etica

5. Migrazione lenta su DB grandi
- aumenta PHISHING_MIGRATION_BATCH_SIZE (esempio 5000)

6. Instabilita invio SMTP reale
- regola PHISHING_SMTP_TIMEOUT_SECONDS e PHISHING_SMTP_MAX_RETRIES
- regola PHISHING_SMTP_RETRY_BACKOFF_SECONDS per evitare retry aggressivi
- verifica awareness.log per distinguere errori temporanei/permanenti

## 15) Limiti noti
- autenticazione admin basata su token condiviso
- nessun HTTPS integrato (server HTTP locale)
- sessioni admin mantenute in memoria processo
- storage/report locale basato su SQLite

## 16) Roadmap

Alta priorita:
1. RBAC con ruoli separati admin/auditor
2. audit esteso per accesso dashboard e export sensibili
3. persistenza sessione oltre il ciclo di vita processo
4. hardening deployment con reverse proxy HTTPS

Media priorita:
1. filtri dashboard combinati (user/scenario/trusted)
2. test HTTP negativi aggiuntivi (cookie invalidi, CSRF replay, payload limite)
3. espansione /metrics (latenza e aggregazioni status code)
4. retention differenziata per tipo evento

Bassa priorita:
1. packaging installabile con entrypoint CLI
2. backend storage alternativo per concorrenza elevata

## 17) Uso responsabile
BluePhish e destinato esclusivamente a training autorizzato, awareness e ricerca interna.
Gli utenti sono responsabili della conformita a leggi, policy e principi etici.
