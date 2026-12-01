-- v9: esecuzione degli strumenti di analisi da parte della piattaforma (iniettati nelle pipeline)
ALTER TABLE sec_tools ADD COLUMN command text, ADD COLUMN bin_name text, ADD COLUMN autorun text NOT NULL DEFAULT 'off' CHECK (autorun IN ('off','trusted','all')),
  ADD COLUMN network text NOT NULL DEFAULT 'none' CHECK (network IN ('none','egress')), ADD COLUMN timeout_s int NOT NULL DEFAULT 300;
