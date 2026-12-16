# Tikpilot²

[English](README.md) · **Italiano**

[![test](https://github.com/rollopack/tikpilot2/actions/workflows/tests.yml/badge.svg)](https://github.com/rollopack/tikpilot2/actions/workflows/tests.yml)
[![licenza: GPL-3.0](https://img.shields.io/badge/licenza-GPL--3.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

Gestione indipendente di reti MikroTik: monitoraggio della flotta, operazioni
di massa, backup più flessibili, esportazione per Winbox e due flussi distinti
per WireGuard. Molte sezioni esistenti sono state riviste. Self-hosted, senza
cloud e open source.

Tikpilot² viene usato nell’installazione del manutentore per gestire un parco
di circa **300 dispositivi**. È la dimensione della flotta operativa, non il
numero di apparati di un test formale o un benchmark.

L’interfaccia è disponibile in inglese e italiano. L’applicazione gira come
singolo processo Python e non richiede Redis, Celery, Node.js né una fase di
build del frontend. Non carica risorse da CDN e può funzionare in una rete senza
accesso a Internet.

Tikpilot² è un’evoluzione indipendente di [Tikpilot di maximdr86](https://github.com/maximdr86/tikpilot).
La gestione dei peer client WireGuard deriva da
[rollopack/mikrotik-wireguard](https://github.com/rollopack/mikrotik-wireguard).
Vedi [Origine, attribuzioni e licenza](#origine-attribuzioni-e-licenza).
L’aggiornamento in-place dal Tikpilot originale dovrebbe funzionare, ma non è
stato testato né garantito: prima fai un backup e consulta le
[note di compatibilità (in inglese)](COMPATIBILITY.md). Una nuova installazione può
importare l’inventario dei dispositivi da CSV, ma non la cronologia operativa.

![Dashboard Tikpilot²](docs/screenshots/dashboard.png)

*Tutte le schermate mostrano Tikpilot², inclusa la sezione WireGuard per i peer
client. Illustrano l’interfaccia e non costituiscono un benchmark
dell’installazione che gestisce circa 300 dispositivi.*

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

Le regole pianificate definiscono destinazione, orario e numero di copie. Gli
export testuali escludono i valori sensibili per impostazione predefinita; è
possibile abilitarli esplicitamente con `show-sensitive`. Questi file contengono
password e altri segreti e restano sul server secondo la conservazione
configurata: abilita l’opzione solo se necessaria e proteggi l’accesso ai backup.
La sezione Backup supporta anche l’eliminazione multipla. Con Docker, la
directory `/data/backups` può essere montata su un disco o NAS separato.

Il pannello può inoltre creare un archivio di ripristino con database, chiave
di cifratura, backup dei router e codice della versione corrispondente. Proteggi
quell’archivio come una credenziale privilegiata: contiene la chiave necessaria
a recuperare le password dei dispositivi.

Per ripristinare i dati in un container Docker esistente, estrai l’archivio,
ferma il container e, dalla directory estratta, esegui:

```bash
docker stop tikpilot
docker cp data/. tikpilot:/data/
docker start tikpilot
```

Sostituisci `tikpilot` con il nome effettivo del container se è diverso. Prima
del ripristino, salva i dati già presenti: i file omonimi verranno sovrascritti,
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

Python 3.10 o successivo, oppure Docker. Il server deve poter raggiungere i
router sulla RouterOS API e, per le funzioni corrispondenti, via SSH.

### Docker

```bash
git clone https://github.com/rollopack/tikpilot2.git
cd tikpilot2
cp .env.example .env
docker compose up -d --build
```

Apri `http://indirizzo-server:8080`. Al primo accesso usa `admin` / `admin` e
cambia subito la password. Le impostazioni sono nel file `.env` sul server.

Per conservare i backup su un volume dedicato, aggiungi in
`docker-compose.yml` un mount per `/data/backups`, ad esempio:

```yaml
- /mnt/nas/tikpilot2-backups:/data/backups
```

Monta disco o NAS prima di avviare il container e verifica che la directory sia
scrivibile dall’applicazione.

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
