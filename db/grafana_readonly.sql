-- Runs once, when the docker volume is first created.
-- Grafana logs in as mimamori_ro, which can only read. A dashboard bug or a
-- leaked Grafana session can then never change events or alerts.
-- The password is for this local, throwaway database only.
CREATE ROLE mimamori_ro LOGIN PASSWORD 'mimamori_ro';
GRANT CONNECT ON DATABASE mimamori TO mimamori_ro;
GRANT USAGE ON SCHEMA public TO mimamori_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO mimamori_ro;
-- Tables are created later by the collector and runner (as user mimamori);
-- this makes those future tables readable too.
ALTER DEFAULT PRIVILEGES FOR ROLE mimamori IN SCHEMA public GRANT SELECT ON TABLES TO mimamori_ro;
