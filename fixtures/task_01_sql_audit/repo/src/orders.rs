pub fn fetch_orders_unsafe(user_id: &str) -> String {
    format!("SELECT id, total_cents FROM orders WHERE user_id = '{}'", user_id)
}
