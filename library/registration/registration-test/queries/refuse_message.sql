ALTER TABLE outbox ADD CONSTRAINT refuse_message CHECK (false) NOT VALID;
