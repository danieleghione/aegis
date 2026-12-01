-- v4: semplificazione — unione automatica delle richieste di revisione quando sono approvate e verdi
ALTER TABLE merge_requests ADD COLUMN auto_merge boolean NOT NULL DEFAULT false;
