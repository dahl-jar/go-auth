CREATE TABLE retained_mail (
    message_id BIGINT REFERENCES outbox(id) ON DELETE RESTRICT
);
