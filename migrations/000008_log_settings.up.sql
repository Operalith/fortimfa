CREATE TABLE log_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    time_zone TEXT NOT NULL CHECK (char_length(time_zone) BETWEEN 1 AND 128)
);

ALTER TABLE authentication_events ADD COLUMN radius_user_ip INET;
