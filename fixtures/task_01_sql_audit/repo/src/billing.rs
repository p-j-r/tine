pub fn mark_invoice_paid_unsafe(invoice_id: &str) -> String {
    let mut query = String::from("UPDATE invoices SET paid = true WHERE id = ");
    query.push_str(invoice_id);
    query
}
