# Note per Claude (manutenzione dell'app Presenze)

Il titolare non programma: ogni modifica la fai tu, senza chiedergli copia-incolla.

## Architettura
- Sito statico su GitHub Pages (questo archivio, ramo `main`, cartella principale). Nessun build: HTML + JS puro.
  - `index.html` app dipendenti (fetch diretto alle RPC PostgREST, solo header `apikey`).
  - `admin.html` pannello (supabase-js v2 e SheetJS da jsDelivr; login email+password Supabase Auth).
  - `config.js` URL Supabase e chiave publishable (pubblica per definizione).
- Supabase progetto `vbomjzbwqyglxnugttgd` (organizzazione PRESENZE, eu-west-1). Schema completo in `supabase/schema.sql`:
  tieni il file allineato a ogni migrazione.
- Backup: archivio privato `jellyfishtechnology/presenze-backup`, GitHub Action lun/gio, secret `BACKUP_TOKEN`
  generato dal pannello (Impostazioni). Non scrivere mai codici segreti in un archivio.

## Regole di sicurezza da mantenere
- Gli anonimi non hanno accesso alle tabelle: solo alle funzioni `employee_*` e `backup_export`.
- Gli amministratori (tabella `admins`) leggono le tabelle con RLS; scrivono solo tramite funzioni `admin_*`
  che registrano in `punch_audit`. Correzioni sempre con motivo; le timbrature si eliminano solo logicamente (`deleted_at`).
- PIN solo cifrati (bcrypt), mai restituiti salvo alla creazione. Token dispositivi salvati come SHA-256.
- Errori di PIN restituiti e non sollevati (altrimenti il limite tentativi viene annullato dal rollback).
- Privacy: solo nome di battesimo, nessun altro dato personale. Posizione solo all'istante della timbratura.
- Con la posizione attiva nelle impostazioni (scelta del titolare) la timbratura senza coordinate è rifiutata
  (`posizione_obbligatoria`) sia dall'app sia dal database. Le correzioni dell'amministratore non richiedono posizione.
- Il dipendente vede solo le proprie timbrature (`employee_history`, per mese).

## Verifica dopo le modifiche
- Prima di applicare SQL, provalo in locale (PGlite con pgcrypto, stub di `auth.uid()`/`auth.jwt()` e ruoli anon/authenticated).
- Dopo una migrazione: `get_advisors` security; gli avvisi su funzioni SECURITY DEFINER `employee_*`, `admin_*`, `backup_export` sono voluti.
- `index.html` contiene `APP_VERSION`: aumentalo a ogni modifica dell'app dipendenti, così i telefoni si aggiornano da soli.
