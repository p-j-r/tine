pub fn decode_tine_error(val: &tine_std::json::Value) -> Result<tine_std::TineError, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "expected object for TineError".to_string())?;
    if obj.is_empty() {
        return Err("empty TineError object".to_string());
    }
    if obj.len() != 1 {
        return Err(format!(
            "expected single-variant object for TineError, got {} keys",
            obj.len()
        ));
    }
    let (variant, msg_val) = obj
        .iter()
        .next()
        .ok_or_else(|| "empty TineError object".to_string())?;
    let msg = msg_val
        .as_str()
        .ok_or_else(|| format!("expected string message for TineError::{variant}"))?
        .to_string();
    match variant.as_str() {
        "Io" => Ok(tine_std::TineError::Io(msg)),
        "PermissionDenied" => Ok(tine_std::TineError::PermissionDenied(msg)),
        "NotFound" => Ok(tine_std::TineError::NotFound(msg)),
        "InvalidInput" => Ok(tine_std::TineError::InvalidInput(msg)),
        "Json" => Ok(tine_std::TineError::Json(msg)),
        "Regex" => Ok(tine_std::TineError::Regex(msg)),
        "Csv" => Ok(tine_std::TineError::Csv(msg)),
        "Patch" => Ok(tine_std::TineError::Patch(msg)),
        "Host" => Ok(tine_std::TineError::Host(msg)),
        "Limit" => Ok(tine_std::TineError::Limit(msg)),
        "Conflict" => Ok(tine_std::TineError::Conflict(msg)),
        "Rejected" => Ok(tine_std::TineError::Rejected(msg)),
        "TooLarge" => Ok(tine_std::TineError::TooLarge(msg)),
        "Unavailable" => Ok(tine_std::TineError::Unavailable(msg)),
        "Other" => Ok(tine_std::TineError::Other(msg)),
        "Custom" => Ok(tine_std::TineError::Custom(msg)),
        other => Err(format!("unknown TineError variant: {other}")),
    }
}

pub fn encode_tine_error(err: &tine_std::TineError) -> (&'static str, &str) {
    match err {
        tine_std::TineError::Io(m) => ("Io", m.as_str()),
        tine_std::TineError::PermissionDenied(m) => ("PermissionDenied", m.as_str()),
        tine_std::TineError::NotFound(m) => ("NotFound", m.as_str()),
        tine_std::TineError::InvalidInput(m) => ("InvalidInput", m.as_str()),
        tine_std::TineError::Json(m) => ("Json", m.as_str()),
        tine_std::TineError::Regex(m) => ("Regex", m.as_str()),
        tine_std::TineError::Csv(m) => ("Csv", m.as_str()),
        tine_std::TineError::Patch(m) => ("Patch", m.as_str()),
        tine_std::TineError::Host(m) => ("Host", m.as_str()),
        tine_std::TineError::Limit(m) => ("Limit", m.as_str()),
        tine_std::TineError::Conflict(m) => ("Conflict", m.as_str()),
        tine_std::TineError::Rejected(m) => ("Rejected", m.as_str()),
        tine_std::TineError::TooLarge(m) => ("TooLarge", m.as_str()),
        tine_std::TineError::Unavailable(m) => ("Unavailable", m.as_str()),
        tine_std::TineError::Other(m) => ("Other", m.as_str()),
        tine_std::TineError::Custom(m) => ("Custom", m.as_str()),
    }
}

pub fn parse_host_call_log(raw: &str) -> Result<tine_std::host::HostCallLog, String> {
    let root = tine_std::json::parse(raw).map_err(|e| e.to_string())?;
    let records_val = root
        .as_object()
        .and_then(|m| m.get("records"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing records array in HostCallLog".to_string())?;

    let mut records = Vec::with_capacity(records_val.len());
    for item in records_val {
        let obj = item
            .as_object()
            .ok_or_else(|| "HostCallRecord must be an object".to_string())?;
        let capability = obj
            .get("capability")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing capability".to_string())?
            .to_string();
        let method = obj
            .get("method")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing method".to_string())?
            .to_string();
        let args = obj
            .get("args")
            .cloned()
            .ok_or_else(|| "missing args in HostCallRecord".to_string())?;
        let res_obj = obj
            .get("result")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "missing result object".to_string())?;
        let result = match (res_obj.get("Ok"), res_obj.get("Err")) {
            (Some(ok_val), None) => Ok(ok_val.clone()),
            (None, Some(err_val)) => Err(decode_tine_error(err_val)?),
            (Some(_), Some(_)) => {
                return Err("result object cannot contain both Ok and Err keys".to_string());
            }
            (None, None) => return Err("result object missing Ok or Err key".to_string()),
        };
        records.push(tine_std::host::HostCallRecord {
            capability,
            method,
            args,
            result,
        });
    }
    Ok(tine_std::host::HostCallLog { records })
}
