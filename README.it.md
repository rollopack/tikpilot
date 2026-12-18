# Tikpilot²

[English](README.md) · **Italiano**

[![test](https://github.com/rollopack/tikpilot2/actions/workflows/tests.yml/badge.svg)](https://github.com/rollopack/tikpilot2/actions/workflows/tests.yml)
[![licenza: GPL-3.0](https://img.shields.io/badge/licenza-GPL--3.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

![Social preview di Tikpilot²](docs/brand/social_preview.jpeg)

Tikpilot² è un pannello self-hosted e open source per la gestione di flotte
MikroTik: monitoraggio, operazioni RouterOS di massa, backup, esportazione
Winbox e due flussi WireGuard distinti.

Gira come singolo processo Python con SQLite; non richiede Redis, Celery,
Node.js né una fase di build del frontend. L’interfaccia è in inglese e
italiano, senza risorse di terze parti caricate a runtime.

Tikpilot² è mantenuto indipendentemente dal progetto originale. Prima di
aggiornare in-place da Tikpilot, fai un backup e leggi le
[note di compatibilità (in inglese)](COMPATIBILITY.md): l’aggiornamento non è
stato testato né garantito. Una nuova installazione può importare l’inventario
da CSV, ma non la cronologia operativa. Vedi
[Origine, attribuzioni e licenza](#origine-attribuzioni-e-licenza).

![Dashboard Tikpilot²](docs/screenshots/dashboard.png)

| | |
|---|---|
| ![Dispositivi](docs/screenshots/devices.png) | ![Client connessi](docs/screenshots/clients.png) |
| **Dispositivi.** Filtri, ricerca, ordinamento, versione RouterOS e uptime | **Client connessi.** Dispositivi collegati ai router |
| ![Script](docs/screenshots/scripts.png) | ![Log dispositivi](docs/screenshots/logs.png) |
| **Script.** Libreria e inventario degli script sui router | **Log dispositivi.** Syslog della flotta con filtri e regole |
| ![Operazioni di massa](docs/screenshots/actions.png) | ![Job](docs/screenshots/jobs.png) |
| **Operazioni di massa.** Riavvii, aggiornamenti, script e backup | **Job.** Storico con esito per dispositivo |
| ![Dettaglio dispositivo](docs/screenshots/device.png) | ![Peer client WireGuard](docs/screenshots/wireguard-links.png) |
| **Dispositivo.** Stato, client, latenza e perdita | **Peer client WireGuard.** Gestione dei dispositivi client sull’interfaccia WireGuard |

<details>
<summary>Altre schermate: backup, gruppi, audit, permessi, porte, servizi e WireGuard site-to-site</summary>

![Backup](docs/screenshots/backups.png)
![Gruppi](docs/screenshots/groups.png)
![Registro audit](docs/screenshots/history.png)
![Permessi](docs/screenshots/permissions.png)
![Porte e servizi](docs/screenshots/device-ports.png)
![WireGuard site-to-site](docs/screenshots/wireguard.png)

</details>

*Le schermate illustrano l’interfaccia; non sono un benchmark delle prestazioni.*

## Funzioni principali

### Gestione della flotta

- Elenco dispositivi con filtri, ricerca e ordinamento; filtri per modello,
  operatore e versione RouterOS.
- Alias locali per i modelli, senza modificare il nome hardware restituito da
  RouterOS.
- Importazione da CSV ed esportazione dell’inventario client in formato Excel.
- Operazioni singole o di massa: controlli, riavvii, script, comandi API e SSH,
  aggiornamenti RouterOS e RouterBOOT e test di velocità tra sedi. Ogni
  operazione mostra avanzamento ed esito per dispositivo.
- Esportazione dell’indirizzario in formato Winbox 4 `.cdb`. Le password sono
  escluse per impostazione predefinita; se incluse, sono in chiaro nel file.

### Monitoraggio, inventario e sicurezza

Monitoraggio della disponibilità, storico delle interruzioni, latenza e perdita
di pacchetti misurate dal router, traffico delle interfacce e mappa della
flotta. La dashboard raccoglie in un unico elenco ciò che richiede attenzione:
dispositivi offline o instabili, backup obsoleti, syslog interrotto, risorse
scarse, servizi RouterOS rischiosi e aggiornamenti disponibili.

L’inventario del dispositivo mostra porte, VLAN, bridge, PoE, vicini, servizi
attivi e sensori. Il syslog può essere ricevuto via UDP o TCP, filtrato,
evidenziato, esportato e collegato al dispositivo d’origine.

L’azione di massa **Disable insecure services** aiuta a disattivare servizi
RouterOS non sicuri preservando il percorso di gestione protetto e verificando
la connettività.

### WireGuard: gestione dei peer client

Questa è una nuova sezione, distinta dai collegamenti router-to-router
descritti più avanti. È integrata a partire dal progetto
[MikroTik WireGuard Peer Manager](https://github.com/rollopack/mikrotik-wireguard).

Seleziona un router gestito e un’interfaccia WireGuard attiva. Tikpilot² assegna
un indirizzo libero della subnet, genera una coppia di chiavi e una chiave
precondivisa (PSK) obbligatoria, quindi prepara la configurazione client.
L’esportazione è disponibile come file WireGuard `.conf`, script RouterOS
`.rsc` o codice QR. La chiave privata viene mostrata alla creazione o al rinnovo
delle chiavi e non viene salvata dal pannello.

L’elenco permette di cercare, ordinare e sfogliare i peer per pagine; mostra
endpoint, stato, ultimo handshake e traffico. Gli operatori autorizzati possono
rinominare, attivare, disattivare o eliminare un peer e rigenerarne le chiavi.
Una vista separata aiuta a collegare i peer ai vicini MikroTik rilevati
dall’inventario. L’endpoint pubblico si configura per router e interfaccia.

La configurazione client contiene materiale segreto: trasferisci il file o il
QR solo al dispositivo previsto e trattalo come una credenziale.

I client esterni possono usare l’API peer compatibile con WireGuard Manager,
protetta da Bearer token. Ogni token è vincolato a un’interfaccia router; creane
uno per ogni destinazione in **Impostazioni → API WireGuard**. Consulta la
[guida API M2M](docs/wireguard-m2m-api.md) per azioni, esempi, scadenza e revoca.

### WireGuard: collegamenti tra sedi

La sezione **Site-to-site WireGuard** crea collegamenti hub-and-spoke tra
router. Legge dal router le impostazioni dell’hub, genera la configurazione
dello spoke e aggiunge le route necessarie. Per peer non MikroTik può generare
una configurazione `wg-quick`. È un flusso distinto dalla gestione dei peer
client.

### Backup

I backup binari e gli export testuali vengono archiviati sul server, ricercati e
scaricati. Il trasporto predefinito prova SFTP e può ripiegare su FTP; si può
configurare SFTP obbligatorio per evitare FTP sui router.

Le regole pianificate definiscono destinazione e orario. Gli
export testuali escludono i valori sensibili per impostazione predefinita; è
possibile abilitarli esplicitamente con `show-sensitive`. Questi file contengono
password e altri segreti in chiaro: abilita l’opzione solo se necessaria e
proteggi l’accesso ai backup.

Prima di un aggiornamento RouterOS puoi scegliere se creare il backup binario
`.backup`, l’export `.rsc` o entrambi; per impostazione predefinita vengono
creati entrambi. L’inclusione dei valori sensibili nell’export pre-aggiornamento
è disattivata e richiede una scelta esplicita.

Ogni regola ricorrente definisce quante copie conservare. Le nuove regole
partono da **3**; quelle esistenti mantengono il valore salvato. `.backup` e
`.rsc` creati dalla stessa operazione contano come un solo set. Solo le
schedulazioni ricorrenti potano: i backup manuali e pre-aggiornamento possono
superare temporaneamente N e vengono considerati al successivo run della regola
corrispondente. La potatura include anche i vecchi file `.backup` e `.rsc`
generati da Tikpilot nella cartella del dispositivo, anche se privi di record
nel database. I dispositivi per cui il backup pianificato fallisce non vengono
potati.

Se più regole riguardano lo stesso router, i job vengono eseguiti in sequenza e
ciascuna applica il proprio N all’intera cronologia. Una regola con N più basso
può eliminare definitivamente set che una regola successiva con N maggiore non
può ripristinare. Gli archivi del pannello costituiscono una categoria separata
e usano il N della propria regola ricorrente; gli archivi manuali attendono
l’esecuzione di quella regola.
La sezione Backup supporta anche l’eliminazione multipla. Con Docker, la
directory `/data/backups` può essere montata su un disco o NAS separato.

Il pannello può inoltre creare un archivio di ripristino con database, chiave
di cifratura, backup dei router e codice della versione corrispondente. Proteggi
quell’archivio come una credenziale privilegiata: contiene la chiave necessaria
a recuperare le password dei dispositivi.

Per ripristinare i dati in un container Docker esistente, estrai l’archivio,
ferma il container e, dalla directory estratta, esegui:

```bash
docker stop tikpilot2
docker cp data/. tikpilot2:/data/
docker start tikpilot2
```

Sostituisci `tikpilot2` con il nome effettivo del container se è diverso
(nelle installazioni precedenti potrebbe essere ancora `tikpilot`). Prima del
ripristino, salva i dati già presenti: i file omonimi verranno sovrascritti,
mentre gli altri resteranno. Accedi poi con l’account contenuto nel database
ripristinato.

### Altre funzioni

- Libreria degli script e inventario di quelli effettivamente presenti sui
  router.
- Rapporti stampabili sulla disponibilità della flotta o di un singolo sito,
  con esportazione CSV.
- Avvisi Telegram aggregati, soglie, orari di quiete e pause per sito.
- Pagine pubbliche di stato per gruppo, senza mostrare indirizzi o dettagli
  interni della rete.
- Registro di audit, permessi per utente e ambito, inviti a scadenza e
  protezione dei dati dei dispositivi.
- Script `tools/update.sh` per aggiornamenti controllati con backup del codice
  e ripristino automatico se l’applicazione non torna disponibile.
- Controllo facoltativo delle nuove versioni, disattivato per impostazione
  predefinita (`UPDATE_CHECK=1` per abilitarlo).

## Requisiti e installazione

È richiesto Python 3.10 o successivo. L’immagine Docker include Python 3.12 e
SQLite; Tikpilot gira come singolo processo e non richiede un database o una
coda di job separati. Per la produzione usa un servizio Linux o l’immagine
Docker fornita.

Non sono pubblicati requisiti minimi di CPU o RAM: l’uso dipende dalla
dimensione della flotta, dagli intervalli di monitoraggio, dai job concorrenti
e dalla conservazione dei backup. In Docker, database e backup si trovano sotto
`/data`.

Esempio indicativo dell’installazione Docker del manutentore, con **quasi 400
dispositivi**:

| Misurazione | Valore osservato |
|---|---:|
| RAM del container | 502,8 MiB dopo 2 minuti dall’avvio; una rilevazione precedente dopo 18 ore era 632,9 MiB |
| Immagine `tikpilot2:latest` | 285 MB, secondo Docker |
| Dati persistenti `./data` | 357 MiB, inclusi database, chiavi e almeno tre backup dei router |

Il container non ha limiti espliciti di CPU o memoria. Sono valori osservati,
non requisiti minimi, raccomandazioni o benchmark: la RAM varia con l’attività e
lo spazio su disco con la conservazione dei backup. Il server deve poter
raggiungere i router via RouterOS API e, per le funzioni corrispondenti, via SSH.

### Docker

```bash
git clone https://github.com/rollopack/tikpilot2.git
cd tikpilot2
cp .env.example .env
docker compose up -d --build
```

Apri `http://indirizzo-server:8080`. Al primo accesso usa `admin` / `admin` e
cambia subito la password. Le impostazioni sono nel file `.env` sul server.

Per conservare i backup su un disco o NAS dedicato, mantieni il mount predefinito
`./data:/data` e aggiungi il mount supplementare in un file locale
`docker-compose.override.yml`, accanto a `docker-compose.yml`. Compose carica
automaticamente questo override, lasciando intatto il file principale tracciato:

```yaml
services:
  tikpilot2:
    volumes:
      - /mnt/nas/tikpilot2-backups:/data/backups
```

Applica la configurazione con `docker compose up -d`. Il file di override è
locale ed escluso da Git e dal contesto di build Docker, quindi gli
aggiornamenti del repository non lo sovrascrivono.

Monta il disco o il NAS prima di avviare il container e verifica che la
directory sia scrivibile dall’applicazione.

### Ubuntu come servizio

```bash
cd ~/tikpilot2
sudo bash install-ubuntu.sh
```

Lo script installa le dipendenze, crea l’utente di servizio e configura
l’avvio automatico. I nomi attuali del servizio e della directory installata
sono `tikpilot` e `/opt/tikpilot`.

### Creazione dell’utente MikroTik

Abilita API e limita l’accesso all’indirizzo del server. Adatta le policy alle
operazioni che intendi autorizzare; per esempio:

```routeros
/ip service set api disabled=no port=8728 address=192.0.2.10/32
/user group add name=tikpilot policy=api,read,write,test,ftp,reboot,policy
/user add name=tikpilot group=tikpilot password="StrongPassword" address=192.0.2.10/32
```

Per i backup, Tikpilot² prova SFTP tramite SSH e può ripiegare su FTP con
`BACKUP_TRANSPORT=auto`. Con `BACKUP_TRANSPORT=sftp` e la policy `ssh` puoi
evitare di abilitare FTP. Non concedere `sensitive` se non serve un export che
includa valori riservati.

## Configurazione e sicurezza

Le impostazioni si trovano in `.env`; la raccolta dati, le soglie e il sistema
possono essere configurati anche dal pannello. Tra le variabili più usate:

| Variabile | Predefinito | Funzione |
|---|---:|---|
| `DEFAULT_LANG` | `en` | Lingua iniziale dell’interfaccia: `en` o `it` |
| `DATA_DIR` | `./data` | Database, chiavi di cifratura e backup |
| `BACKUP_TRANSPORT` | `auto` | Trasporto backup: SFTP con fallback FTP, `sftp` o `ftp` |
| `MONITOR_ENABLED` | `1` | Monitoraggio disponibilità |
| `UPDATE_CHECK` | `0` | Controllo facoltativo di nuove release |
| `ADMIN_NETWORKS` | vuoto | Reti autorizzate ad accedere al pannello |
| `COOKIE_SECURE` | `0` | Impostare `1` dietro HTTPS |

Le password dei router sono cifrate con una chiave custodita sotto `DATA_DIR`.
Proteggi e salva separatamente `data/fernet.key`: senza di essa non sarà
possibile decifrare le password. Prima di aggiornare o riutilizzare dati
esistenti, crea un backup completo e provalo su una copia isolata.

Il pannello ascolta in HTTP e va collocato dietro un reverse proxy TLS quando
serve HTTPS. Limita l’accesso alla rete di gestione o a una VPN e assegna
all’utente RouterOS soltanto le policy necessarie.

## Test e contributi

I test non richiedono un router fisico:

```bash
./check.sh
./check.sh --all
```

La suite usa un router simulato che implementa il protocollo RouterOS API.
Per i dettagli tecnici completi, la configurazione estesa e le procedure
operative, consulta il [README in inglese](README.md).

Segnalazioni di bug e richieste di funzionalità: [GitHub Issues](https://github.com/rollopack/tikpilot2/issues).
Le istruzioni di sviluppo e test sono nel README inglese. Per vulnerabilità,
segui [SECURITY.md](SECURITY.md) senza aprire issue pubbliche. Le modifiche
sostanziali devono includere test e aggiornare le traduzioni dell’interfaccia.

La cronologia delle versioni è in [CHANGELOG.md](CHANGELOG.md), attualmente
disponibile in inglese.

## Origine, attribuzioni e licenza

Tikpilot² è sviluppato e rilasciato indipendentemente da
[Tikpilot di maximdr86](https://github.com/maximdr86/tikpilot), da cui deriva il
codice originario; non è affiliato né approvato dal manutentore del progetto
originale. La nuova gestione dei peer client WireGuard deriva da
[rollopack/mikrotik-wireguard](https://github.com/rollopack/mikrotik-wireguard).

Il progetto combinato Tikpilot² è distribuito secondo la
[GNU General Public License versione 3](LICENSE). Il file
[`LICENSE-MIT`](LICENSE-MIT) conserva l’avviso MIT e il copyright del codice
ereditato dal progetto Tikpilot originale.
