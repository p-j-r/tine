pub fn lookup_user_query(email: &str) -> (&'static str, String) {
    ("SELECT id, role FROM users WHERE email = $1", email.trim().to_lowercase())
}
