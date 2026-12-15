ALTER TABLE outbox ADD CONSTRAINT reject_registration_mail CHECK (false) NOT VALID;
