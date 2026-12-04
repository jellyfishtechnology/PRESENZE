# Presenze

App gratuita per la rilevazione delle presenze.

- **App dipendenti:** `index.html`. Accesso con PIN di 6 cifre, ricordato dal telefono. Pulsanti Entrata, Pausa e Uscita. Posizione registrata solo al momento della timbratura, se attivata.
- **Pannello amministratore:** `admin.html`. Chi è presente, timbrature e correzioni (con storico), dipendenti e PIN, report mensile in Excel, impostazioni.
- **Dati:** database Supabase privato (UE), protetto da regole di accesso. In questo archivio pubblico c'è solo il codice: nessun nome, timbratura, posizione o PIN.
- **Backup:** automatici nell'archivio privato `presenze-backup`.

Le modifiche si chiedono a Claude, che aggiorna il codice qui e il database su Supabase.
