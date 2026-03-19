CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    username VARCHAR(255) NOT NULL,
    password_hash TEXT NOT NULL,
    phone_number VARCHAR(20),
    security_question TEXT NOT NULL,
    security_answer_hash TEXT NOT NULL,
    failed_attempts INT DEFAULT 0,
    is_locked BOOLEAN DEFAULT FALSE,
    lockout_time TIMESTAMP,
    otp_secret VARCHAR(6),       -- New: To store the generated OTP
    otp_expiry_time TIMESTAMP    -- New: To store the OTP's expiration time
);
