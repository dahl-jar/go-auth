SELECT MAX(issued_at) FROM verification_token WHERE email = $1;
