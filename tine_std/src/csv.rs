use crate::collections::BTreeMap;
use crate::error::{Result, TineError};

/// Parse CSV data into rows of string fields (no header row skipped).
pub fn parse(input: &str) -> Result<Vec<Vec<String>>> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(input.as_bytes());
    let mut rows = Vec::new();
    for rec in rdr.records() {
        let r = rec.map_err(|e| TineError::Csv(e.to_string()))?;
        rows.push(r.iter().map(ToString::to_string).collect());
    }
    Ok(rows)
}

/// Parse CSV data using the first row as column headers, returning ordered maps.
pub fn parse_with_headers(input: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(input.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| TineError::Csv(e.to_string()))?
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut rows = Vec::new();
    for rec in rdr.records() {
        let r = rec.map_err(|e| TineError::Csv(e.to_string()))?;
        let mut row = BTreeMap::new();
        for (idx, h) in headers.iter().enumerate() {
            let val = r.get(idx).unwrap_or("").to_string();
            row.insert(h.clone(), val);
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Encode rows of fields back into CSV text.
pub fn to_csv(rows: &[Vec<String>]) -> Result<String> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    for row in rows {
        wtr.write_record(row)
            .map_err(|e| TineError::Csv(e.to_string()))?;
    }
    let bytes = wtr
        .into_inner()
        .map_err(|e| TineError::Csv(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| TineError::Csv(e.to_string()))
}
