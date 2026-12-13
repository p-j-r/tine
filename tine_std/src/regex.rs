use crate::error::{Result, TineError};

/// A match found by [`Regex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Captures from a [`Regex`] match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captures {
    groups: Vec<Option<Match>>,
}

impl Captures {
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&Match> {
        self.groups.get(index).and_then(|g| g.as_ref())
    }

    pub fn as_str(&self, index: usize) -> Option<&str> {
        self.get(index).map(|m| m.text.as_str())
    }
}

/// Linear-time regular expression engine backed by the `regex` crate.
#[derive(Debug, Clone)]
pub struct Regex {
    inner: regex::Regex,
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Self> {
        let inner = regex::Regex::new(pattern).map_err(|e| TineError::Regex(e.to_string()))?;
        Ok(Self { inner })
    }

    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.inner.is_match(text)
    }

    pub fn find(&self, text: &str) -> Option<Match> {
        self.inner.find(text).map(|m| Match {
            start: m.start(),
            end: m.end(),
            text: m.as_str().to_string(),
        })
    }

    pub fn find_all(&self, text: &str) -> Vec<Match> {
        self.inner
            .find_iter(text)
            .map(|m| Match {
                start: m.start(),
                end: m.end(),
                text: m.as_str().to_string(),
            })
            .collect()
    }

    pub fn captures(&self, text: &str) -> Option<Captures> {
        self.inner.captures(text).map(|caps| {
            let mut groups = Vec::with_capacity(caps.len());
            for i in 0..caps.len() {
                groups.push(caps.get(i).map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                    text: m.as_str().to_string(),
                }));
            }
            Captures { groups }
        })
    }

    pub fn captures_all(&self, text: &str) -> Vec<Captures> {
        self.inner
            .captures_iter(text)
            .map(|caps| {
                let mut groups = Vec::with_capacity(caps.len());
                for i in 0..caps.len() {
                    groups.push(caps.get(i).map(|m| Match {
                        start: m.start(),
                        end: m.end(),
                        text: m.as_str().to_string(),
                    }));
                }
                Captures { groups }
            })
            .collect()
    }

    pub fn replace(&self, text: &str, rep: &str) -> String {
        self.inner.replace(text, rep).into_owned()
    }

    pub fn replace_all(&self, text: &str, rep: &str) -> String {
        self.inner.replace_all(text, rep).into_owned()
    }

    pub fn split(&self, text: &str) -> Vec<String> {
        self.inner.split(text).map(ToString::to_string).collect()
    }
}
