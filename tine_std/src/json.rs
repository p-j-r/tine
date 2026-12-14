use crate::collections::{BTreeMap, HashMap};
use crate::error::{Result, TineError};
use serde::{Deserialize, Serialize};
use std::hash::Hash;
use std::ops::Index;

/// Deterministic JSON value (object keys stored in `BTreeMap` for canonical key ordering).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Value::Bool(_))
    }

    pub fn is_i64(&self) -> bool {
        matches!(self, Value::Int(_))
    }

    pub fn is_f64(&self) -> bool {
        matches!(self, Value::Float(_) | Value::Int(_))
    }

    pub fn is_string(&self) -> bool {
        matches!(self, Value::String(_))
    }

    pub fn is_array(&self) -> bool {
        matches!(self, Value::Array(_))
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Value::Object(_))
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Float(f)
                if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= -9_223_372_036_854_775_808.0
                    && *f < 9_223_372_036_854_775_808.0 =>
            {
                let i = *f as i64;
                if (i as f64) == *f { Some(i) } else { None }
            }
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(i) => u64::try_from(*i).ok(),
            Value::Float(f)
                if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= 0.0
                    && *f < 18_446_744_073_709_551_616.0 =>
            {
                let u = *f as u64;
                if (u as f64) == *f { Some(u) } else { None }
            }
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, Value>> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.get(key),
            _ => None,
        }
    }

    pub fn get_index(&self, index: usize) -> Option<&Value> {
        match self {
            Value::Array(a) => a.get(index),
            _ => None,
        }
    }

    pub fn from_serde_json(v: serde_json::Value) -> Value {
        match v {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Value::Int(i)
                    } else {
                        Value::Float(u as f64)
                    }
                } else {
                    Value::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => Value::String(s),
            serde_json::Value::Array(arr) => {
                Value::Array(arr.into_iter().map(Value::from_serde_json).collect())
            }
            serde_json::Value::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, val) in map {
                    out.insert(k, Value::from_serde_json(val));
                }
                Value::Object(out)
            }
        }
    }

    pub fn to_serde_json(&self) -> serde_json::Value {
        match self {
            Value::Null => serde_json::Value::Null,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Int(i) => serde_json::Value::Number((*i).into()),
            Value::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Value::String(s) => serde_json::Value::String(s.clone()),
            Value::Array(a) => {
                serde_json::Value::Array(a.iter().map(Value::to_serde_json).collect())
            }
            Value::Object(m) => {
                let mut out = serde_json::Map::new();
                for (k, v) in m {
                    out.insert(k.clone(), v.to_serde_json());
                }
                serde_json::Value::Object(out)
            }
        }
    }
}

static NULL_VALUE: Value = Value::Null;

impl Index<&str> for Value {
    type Output = Value;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).unwrap_or(&NULL_VALUE)
    }
}

impl Index<usize> for Value {
    type Output = Value;

    fn index(&self, idx: usize) -> &Self::Output {
        self.get_index(idx).unwrap_or(&NULL_VALUE)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<i32> for Value {
    fn from(i: i32) -> Self {
        Value::Int(i as i64)
    }
}

impl From<i64> for Value {
    fn from(i: i64) -> Self {
        Value::Int(i)
    }
}

impl From<f64> for Value {
    fn from(f: f64) -> Self {
        Value::Float(f)
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}

impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(v: Vec<T>) -> Self {
        Value::Array(v.into_iter().map(Into::into).collect())
    }
}

pub fn parse(input: &str) -> Result<Value> {
    let v: serde_json::Value =
        serde_json::from_str(input).map_err(|e| TineError::Json(e.to_string()))?;
    Ok(Value::from_serde_json(v))
}

pub fn to_string(v: &Value) -> String {
    serde_json::to_string(&v.to_serde_json()).unwrap_or_else(|_| "null".to_string())
}

pub fn to_string_pretty(v: &Value) -> String {
    serde_json::to_string_pretty(&v.to_serde_json()).unwrap_or_else(|_| "null".to_string())
}

/// Derive-free JSON conversion trait for Tine-supported types (`§3.3`).
pub trait TineJson: Sized {
    fn to_json(&self) -> Value;
    fn from_json(v: &Value) -> Result<Self>;
}

pub fn to_json<T: TineJson>(val: &T) -> Value {
    val.to_json()
}

pub fn from_json<T: TineJson>(v: &Value) -> Result<T> {
    T::from_json(v)
}

pub fn to_json_string<T: TineJson>(val: &T) -> String {
    to_string(&val.to_json())
}

pub fn from_json_str<T: TineJson>(s: &str) -> Result<T> {
    let v = parse(s)?;
    T::from_json(&v)
}

impl TineJson for Value {
    fn to_json(&self) -> Value {
        self.clone()
    }
    fn from_json(v: &Value) -> Result<Self> {
        Ok(v.clone())
    }
}

impl TineJson for () {
    fn to_json(&self) -> Value {
        Value::Null
    }
    fn from_json(v: &Value) -> Result<Self> {
        if v.is_null() {
            Ok(())
        } else {
            Err(TineError::Json("expected null for ()".into()))
        }
    }
}

impl TineJson for bool {
    fn to_json(&self) -> Value {
        Value::Bool(*self)
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_bool()
            .ok_or_else(|| TineError::Json("expected bool".into()))
    }
}

impl TineJson for i8 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_i64()
            .ok_or_else(|| TineError::Json("expected integer".into()))?;
        i8::try_from(i).map_err(|_| TineError::Json("i8 overflow".into()))
    }
}

impl TineJson for i16 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_i64()
            .ok_or_else(|| TineError::Json("expected integer".into()))?;
        i16::try_from(i).map_err(|_| TineError::Json("i16 overflow".into()))
    }
}

impl TineJson for i32 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_i64()
            .ok_or_else(|| TineError::Json("expected integer".into()))?;
        i32::try_from(i).map_err(|_| TineError::Json("i32 overflow".into()))
    }
}

impl TineJson for i64 {
    fn to_json(&self) -> Value {
        Value::Int(*self)
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_i64()
            .ok_or_else(|| TineError::Json("expected i64".into()))
    }
}

impl TineJson for i128 {
    fn to_json(&self) -> Value {
        if let Ok(i) = i64::try_from(*self) {
            Value::Int(i)
        } else {
            Value::String(self.to_string())
        }
    }
    fn from_json(v: &Value) -> Result<Self> {
        if let Some(i) = v.as_i64() {
            Ok(i as i128)
        } else if let Some(s) = v.as_str() {
            s.parse::<i128>()
                .map_err(|_| TineError::Json("expected i128".into()))
        } else {
            Err(TineError::Json("expected i128".into()))
        }
    }
}

impl TineJson for isize {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_i64()
            .ok_or_else(|| TineError::Json("expected isize".into()))?;
        isize::try_from(i).map_err(|_| TineError::Json("isize overflow".into()))
    }
}

impl TineJson for u8 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_u64()
            .ok_or_else(|| TineError::Json("expected unsigned integer".into()))?;
        u8::try_from(i).map_err(|_| TineError::Json("u8 overflow".into()))
    }
}

impl TineJson for u16 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_u64()
            .ok_or_else(|| TineError::Json("expected u16".into()))?;
        u16::try_from(i).map_err(|_| TineError::Json("u16 overflow".into()))
    }
}

impl TineJson for u32 {
    fn to_json(&self) -> Value {
        Value::Int(*self as i64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let i = v
            .as_u64()
            .ok_or_else(|| TineError::Json("expected u32".into()))?;
        u32::try_from(i).map_err(|_| TineError::Json("u32 overflow".into()))
    }
}

impl TineJson for u64 {
    fn to_json(&self) -> Value {
        if let Ok(i) = i64::try_from(*self) {
            Value::Int(i)
        } else {
            Value::Float(*self as f64)
        }
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_u64()
            .ok_or_else(|| TineError::Json("expected u64".into()))
    }
}

impl TineJson for u128 {
    fn to_json(&self) -> Value {
        if let Ok(i) = i64::try_from(*self) {
            Value::Int(i)
        } else {
            Value::String(self.to_string())
        }
    }
    fn from_json(v: &Value) -> Result<Self> {
        if let Some(u) = v.as_u64() {
            Ok(u as u128)
        } else if let Some(s) = v.as_str() {
            s.parse::<u128>()
                .map_err(|_| TineError::Json("expected u128".into()))
        } else {
            Err(TineError::Json("expected u128".into()))
        }
    }
}

impl TineJson for usize {
    fn to_json(&self) -> Value {
        if let Ok(i) = i64::try_from(*self) {
            Value::Int(i)
        } else {
            Value::Float(*self as f64)
        }
    }
    fn from_json(v: &Value) -> Result<Self> {
        let u = v
            .as_u64()
            .ok_or_else(|| TineError::Json("expected usize".into()))?;
        usize::try_from(u).map_err(|_| TineError::Json("usize overflow".into()))
    }
}

impl TineJson for f32 {
    fn to_json(&self) -> Value {
        Value::Float(*self as f64)
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_f64()
            .map(|f| f as f32)
            .ok_or_else(|| TineError::Json("expected f32".into()))
    }
}

impl TineJson for f64 {
    fn to_json(&self) -> Value {
        Value::Float(*self)
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_f64()
            .ok_or_else(|| TineError::Json("expected f64".into()))
    }
}

impl TineJson for char {
    fn to_json(&self) -> Value {
        Value::String(self.to_string())
    }
    fn from_json(v: &Value) -> Result<Self> {
        let s = v
            .as_str()
            .ok_or_else(|| TineError::Json("expected char string".into()))?;
        let mut chars = s.chars();
        let ch = chars
            .next()
            .ok_or_else(|| TineError::Json("empty char string".into()))?;
        if chars.next().is_some() {
            return Err(TineError::Json("expected single char".into()));
        }
        Ok(ch)
    }
}

impl TineJson for String {
    fn to_json(&self) -> Value {
        Value::String(self.clone())
    }
    fn from_json(v: &Value) -> Result<Self> {
        v.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| TineError::Json("expected string".into()))
    }
}

impl<T: TineJson> TineJson for Option<T> {
    fn to_json(&self) -> Value {
        match self {
            Some(v) => v.to_json(),
            None => Value::Null,
        }
    }
    fn from_json(v: &Value) -> Result<Self> {
        if v.is_null() {
            Ok(None)
        } else {
            Ok(Some(T::from_json(v)?))
        }
    }
}

impl<T: TineJson> TineJson for Vec<T> {
    fn to_json(&self) -> Value {
        Value::Array(self.iter().map(T::to_json).collect())
    }
    fn from_json(v: &Value) -> Result<Self> {
        let arr = v
            .as_array()
            .ok_or_else(|| TineError::Json("expected array".into()))?;
        arr.iter().map(T::from_json).collect()
    }
}

impl<V: TineJson> TineJson for BTreeMap<String, V> {
    fn to_json(&self) -> Value {
        let mut out = BTreeMap::new();
        for (k, v) in self {
            out.insert(k.clone(), v.to_json());
        }
        Value::Object(out)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| TineError::Json("expected object".into()))?;
        let mut out = BTreeMap::new();
        for (k, val) in obj {
            out.insert(k.clone(), V::from_json(val)?);
        }
        Ok(out)
    }
}

impl<K: Eq + Hash + ToString + From<String>, V: TineJson> TineJson for HashMap<K, V> {
    fn to_json(&self) -> Value {
        let mut out = BTreeMap::new();
        for (k, v) in self.iter() {
            out.insert(k.to_string(), v.to_json());
        }
        Value::Object(out)
    }
    fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| TineError::Json("expected object".into()))?;
        let mut out = HashMap::with_capacity(obj.len());
        for (k, val) in obj {
            out.insert(K::from(k.clone()), V::from_json(val)?);
        }
        Ok(out)
    }
}

impl<A: TineJson, B: TineJson> TineJson for (A, B) {
    fn to_json(&self) -> Value {
        Value::Array(vec![self.0.to_json(), self.1.to_json()])
    }
    fn from_json(v: &Value) -> Result<Self> {
        let arr = v
            .as_array()
            .ok_or_else(|| TineError::Json("expected 2-element array".into()))?;
        if arr.len() != 2 {
            return Err(TineError::Json("expected 2-element array".into()));
        }
        Ok((A::from_json(&arr[0])?, B::from_json(&arr[1])?))
    }
}

impl<A: TineJson, B: TineJson, C: TineJson> TineJson for (A, B, C) {
    fn to_json(&self) -> Value {
        Value::Array(vec![self.0.to_json(), self.1.to_json(), self.2.to_json()])
    }
    fn from_json(v: &Value) -> Result<Self> {
        let arr = v
            .as_array()
            .ok_or_else(|| TineError::Json("expected 3-element array".into()))?;
        if arr.len() != 3 {
            return Err(TineError::Json("expected 3-element array".into()));
        }
        Ok((
            A::from_json(&arr[0])?,
            B::from_json(&arr[1])?,
            C::from_json(&arr[2])?,
        ))
    }
}
