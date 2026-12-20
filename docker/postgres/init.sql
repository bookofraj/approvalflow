-- Runs once, when the Postgres data volume is first created.
-- One database per service; each service's Flyway migrations own its schema.
CREATE DATABASE auth_db;
CREATE DATABASE expense_db;
