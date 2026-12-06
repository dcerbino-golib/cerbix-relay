# AGENTS.md — cerbix-relay

## Identità e obiettivo

cerbix-relay è un relay applicativo selettivo SSDP e Wake-on-LAN fra VLAN.
Modulo: github.com/dcerbino-golib/cerbix-relay.
Repository pubblico: https://github.com/dcerbino-golib/cerbix-relay (remoto origin).
Licenza: Apache License 2.0. Versionamento: Semantic Versioning.
La prima release proposta è v0.1.0; non considerarla già pubblicata.

Go è il linguaggio di produzione; Python resta soltanto il riferimento della PoC.
Sviluppo su macOS ARM64, produzione iniziale su Linux ARM64/Raspberry Pi.
Toolchain di sviluppo attualmente utilizzata: Go 1.27.4. Il go.mod dichiara
il minimo Go 1.26.0, verificato sui componenti puri correnti con test locali
macOS ARM64; le future implementazioni richiedono nuove verifiche del minimo.
La cross-compilazione Linux ARM64 non equivale a esecuzione sul target.
GVM è facoltativo e non è un requisito per i contributori esterni. Verificare
la toolchain selezionata senza ricaricare inutilmente credenziali o Portachiavi.

## Avvio delle sessioni e memoria persistente

Per le sessioni significative di sviluppo del titolare che utilizzano
personal-brain, leggere direttamente, con project=cerbix-relay,
brain_get_context, brain_get_status, brain_get_decisions e brain_get_next_steps.
Non usare brain_search finché il titolare non comunica la risoluzione del
problema noto della ricerca globale.

L'integrazione è facoltativa per i contributori esterni. Il progetto deve poter
essere compilato, sviluppato e testato senza personal-brain, token, GVM o
Portachiavi. Le decisioni pubbliche sono documentate negli ADR e nella specifica.

Se MCP non è accessibile, dichiarare il limite e non inventare lo stato
persistente. Proseguire soltanto nelle attività autorizzate che non dipendono
da informazioni mancanti. Distinguere decisioni approvate, proposte, evidenze
statiche, risultati sperimentali comunicati e test realmente eseguiti.

Le istruzioni esplicite correnti del titolare delimitano le azioni autorizzate.
La registrazione di un'architettura non autorizza automaticamente deployment,
pubblicazione, modifiche infrastrutturali o azioni amministrative.

## Architettura e confini

Un unico eseguibile modulare, una coppia di interfacce IPv4, direzioni esplicite,
più dispositivi autorizzati. SSDP e WoL sono abilitabili indipendentemente.
Nessun bridge Ethernet, forwarding generico, proxy HTTP/TCP o gestione
automatica della rete host.

Usare come riferimento cmd/cerbix-relay, internal/config, internal/transport/linux,
internal/ssdp, internal/wol, internal/policy, internal/ratelimit,
internal/service, configs, deploy/systemd, deploy/nftables, docs/adr e testdata.
Creare directory e astrazioni soltanto quando servono.
Separare parsing, policy, stato e trasporto. Isolare il trasporto Linux mediante
build constraints; mantenere la logica testabile su macOS.

SSDP richiede parsing rigoroso, header validati, allowlist ST/NT/NTS, validazione
LOCATION, deduplicazione, limiti, rate limiting e prevenzione dei loop.
Usare socket condiviso, pending e finestre temporali; documentare il rischio
residuo di correlazione imperfetta. Il supporto alle risposte concatenate
richiede fixture rappresentative: non attribuire evidenza sperimentale
a fixture inventate. Mantenere esplicito il profilo LG ThinQ.

WoL accetta soltanto Magic Packet standard di 102 byte o variante ThinQ di
113 byte, validati integralmente per MAC autorizzati. Convertire ThinQ nel
formato standard. Usare cooldown per dispositivo, scheduler non bloccante,
timer cancellabili e code/ritrasmissioni limitate. Nessun MAC sconosciuto
viene autorizzato automaticamente. Limiti e tempi iniziali richiedono collaudo.

## Convenzioni Go e lifecycle

Applicare gofmt; usare naming idiomatico, errori con contesto e responsabilità
chiare. Preferire libreria standard e dipendenze esterne minime, motivate.
Non introdurre framework o interfacce senza un uso concreto.
Usare log/slog per logging strutturato, senza payload o dati privati per default.

Gestire SIGTERM e cancellazione con shutdown ordinato. Ogni goroutine deve
avere un proprietario e una condizione di uscita. Limitare memoria, timer,
code, cache e stato pending; rendere esplicito il comportamento a saturazione.
I test temporali devono usare clock fittizi invece di attese fragili.

## Configurazione e sicurezza

JSON con schema versionato, validazione rigorosa, rifiuto dei campi sconosciuti
e policy default deny. Interfacce e dispositivi devono essere espliciti.
Prevedere --config e --check-config; nessun hot reload nella prima versione.
Tenere le configurazioni operative private fuori dal repository.

Il daemon non modifica nftables, NetworkManager, DHCP, DNS, route o sysctl.
Nessun flush ruleset. Il firewall è amministrato separatamente e le protezioni
devono permanere durante stop o crash. La strategia fail-closed deve includere
l'attivazione delle interfacce e il riavvio dell'host.
Usare servizio systemd, utente dedicato non root e privilegi minimi verificati
sul kernel target. Non assumere universale la configurazione sperimentale.

Non modificare autonomamente l'infrastruttura di produzione. Occorre un incarico
esplicito che definisca intervento e perimetro. Preservare routing e servizi
esistenti, inclusi Tailscale e Docker. Non modificare la PoC o personal-brain
senza istruzioni esplicite per tali progetti.

Non pubblicare IP o MAC reali, hostname privati, topologie operative, credenziali,
token, configurazioni reali, catture o report sensibili. Non stampare segreti.
Usare dati sintetici nelle fixture; i token di sviluppo non sono requisiti
del daemon. Non copiare integralmente i sorgenti privati della PoC.

## Test e verifica

Eseguire controlli pertinenti alla modifica: gofmt, go vet, unit test e test
con clock fittizio; aggiungere fuzzing dei parser e race detector dove supportato.
Verificare la cross-compilazione Linux ARM64.
I test Linux devono coprire isolamento, assenza di leakage e gestione degli
errori. Il piano comprende carico, regressioni dei servizi, LG ThinQ end-to-end,
Tailscale da rete realmente remota, stop, crash, reboot e persistenza.
Eseguire test sul dispositivo di produzione soltanto nell'ambito autorizzato.

Non dichiarare superati test non eseguiti. Separare test locali, laboratorio
Linux e prove reali; registrare esiti, limiti e prerequisiti mancanti.

## Git e documentazione

Usare staging esplicito dei soli file pubblici riesaminati; evitare git add .
prima della revisione privacy. Controllare diff e indice. Non alterare modifiche
del titolare. Non effettuare commit, push, tag, creazione remota o operazioni
distruttive senza autorizzazione nel task corrente o precedente ancora valida.
Il repository remoto è pubblico: ogni push pubblica immediatamente il contenuto.
Eseguire la revisione privacy prima di ogni push; non riscrivere la storia
pubblicata senza autorizzazione esplicita.

Mantenere gli ADR in docs/adr come motivazione pubblica delle decisioni.
AGENTS.md contiene istruzioni operative; personal-brain conserva stato e
continuità. Non duplicare i report operativi nei documenti pubblici.

Nel workflow del titolare, al termine delle attività significative creare
un report Markdown UTF-8
locale in .reports/, esclusa da Git, salvo diversa destinazione richiesta.
Evitare sovrascritture, verificare il file mediante rilettura e riportarne
il percorso effettivo. Non includere segreti. Fornire il comando pbcopy
con il percorso assoluto effettivo del report per condividerlo con ChatGPT.
Se il task vieta scritture, rispettare il divieto e segnalare l'eccezione.

## Checkpoint personal-brain

Questa sezione riguarda il workflow del titolare con personal-brain e non
impone l'uso del servizio ai contributori esterni.

Alla fine di un'attività significativa valutare se proporre un checkpoint;
non crearne uno per ogni modifica minore. Verificare prima strumenti e schema,
stato attuale, duplicati e corrispondenza esatta dei testi da sostituire.
Se non è possibile verificare le proposte già esistenti, dichiararlo prima
di inviare una nuova proposta.

Inviare solo aggiornamenti autorizzati, con decisioni già approvate e attività
effettivamente completate. Segnare soltanto gli ID giustificati dalle evidenze.
Non modificare direttamente i documenti della knowledge base.
Non inventare strumenti o comandi amministrativi.

Lifecycle: propose → approvazione umana → prepare → apply → verify.
Codex non approva, prepara o applica autonomamente checkpoint e non automatizza
le conferme umane. Distinguere proposta pending, decisione approvata e
applicazione verificata. Dopo l'applicazione umana rileggere i quattro documenti.
In caso di errore o esito ambiguo dell'invio, non ripetere automaticamente.
