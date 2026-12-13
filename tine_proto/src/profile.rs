//! Zero-overhead `Copy` capability profile bitmask (`CapProfile`).

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Bitmask of enabled `Cx` root capabilities and VC write permission.
///
/// Defaults to [`CapProfile::WOT`] (Wot-first: `cx.vc` read-write enabled; local `cx.repo` opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapProfile(u16);

impl CapProfile {
    pub const VC: u16 = 1 << 0;
    pub const REPO: u16 = 1 << 1;
    pub const WORK: u16 = 1 << 2;
    pub const AGENTS: u16 = 1 << 3;
    pub const JUDGE: u16 = 1 << 4;
    pub const EXEC: u16 = 1 << 5;
    pub const TRANSCRIPT: u16 = 1 << 6;
    pub const CLOCK: u16 = 1 << 7;
    pub const RAND: u16 = 1 << 8;
    pub const VC_WRITE: u16 = 1 << 9;

    /// Wot-first default profile: `cx.vc` (read-write) + `work`, `agents`, `judge`, `exec`,
    /// `transcript`, `clock`, `rand` (no ambient local `cx.repo`).
    pub const WOT: Self = Self(
        Self::VC
            | Self::VC_WRITE
            | Self::WORK
            | Self::AGENTS
            | Self::JUDGE
            | Self::EXEC
            | Self::TRANSCRIPT
            | Self::CLOCK
            | Self::RAND,
    );

    /// Read-only Wot profile: `WOT` without `VC_WRITE`.
    pub const WOT_RO: Self = Self(
        Self::VC
            | Self::WORK
            | Self::AGENTS
            | Self::JUDGE
            | Self::EXEC
            | Self::TRANSCRIPT
            | Self::CLOCK
            | Self::RAND,
    );

    /// Local-repo profile: `cx.repo` (read-only local tree) + `work`, `agents`, `judge`, `exec`,
    /// `transcript`, `clock`, `rand` (no `cx.vc`).
    pub const LOCAL: Self = Self(
        Self::REPO
            | Self::WORK
            | Self::AGENTS
            | Self::JUDGE
            | Self::EXEC
            | Self::TRANSCRIPT
            | Self::CLOCK
            | Self::RAND,
    );

    /// All capabilities enabled (both `cx.vc` read-write and local `cx.repo`).
    pub const ALL: Self = Self(
        Self::VC
            | Self::REPO
            | Self::WORK
            | Self::AGENTS
            | Self::JUDGE
            | Self::EXEC
            | Self::TRANSCRIPT
            | Self::CLOCK
            | Self::RAND
            | Self::VC_WRITE,
    );

    /// Pure deterministic compute profile: only `cx.clock` and `cx.rand`.
    pub const PURE: Self = Self(Self::CLOCK | Self::RAND);

    /// Empty capability profile (all `Cx` capabilities disabled).
    pub const NONE: Self = Self(0);

    /// Returns the raw `u16` bitmask.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Constructs a [`CapProfile`] from raw bits, masking out unknown bits above `ALL`.
    #[inline]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns `true` when all bits in `bit` are active (and `bit != 0`).
    #[inline]
    pub const fn has(self, bit: u16) -> bool {
        bit != 0 && (self.0 & bit) == bit
    }

    /// Returns a copy of `self` with `bit` enabled (masked to valid bits).
    #[inline]
    pub const fn with(self, bit: u16) -> Self {
        Self(self.0 | (bit & Self::ALL.0))
    }

    /// Returns a copy of `self` with `bit` disabled.
    #[inline]
    pub const fn without(self, bit: u16) -> Self {
        Self(self.0 & !bit)
    }

    /// Maps a `Cx` field name (`"vc"`, `"repo"`, `"work"`, `"agents"`, `"judge"`, `"exec"`,
    /// `"transcript"`, `"clock"`, `"rand"`) to its root capability bit.
    #[inline]
    pub const fn field_bit(field: &str) -> Option<u16> {
        match field.as_bytes() {
            b"vc" => Some(Self::VC),
            b"repo" => Some(Self::REPO),
            b"work" => Some(Self::WORK),
            b"agents" => Some(Self::AGENTS),
            b"judge" => Some(Self::JUDGE),
            b"exec" => Some(Self::EXEC),
            b"transcript" => Some(Self::TRANSCRIPT),
            b"clock" => Some(Self::CLOCK),
            b"rand" => Some(Self::RAND),
            _ => None,
        }
    }

    /// Returns `true` if `cx.<field>` is allowed under this profile.
    #[inline]
    pub const fn allows_cx_field(self, field: &str) -> bool {
        match Self::field_bit(field) {
            Some(bit) => self.has(bit),
            None => false,
        }
    }

    /// Returns `true` if both `VC` and `VC_WRITE` are active under this profile.
    #[inline]
    pub const fn allows_vc_write(self) -> bool {
        self.has(Self::VC | Self::VC_WRITE)
    }

    /// Parses a preset name (`"wot"`, `"wot-ro"`, `"local"`, `"all"`/`"full"`, `"pure"`, `"none"`)
    /// or comma-separated capability tokens (`"vc"`, `"vc-write"`, `"repo"`, `"work"`, `"agents"`,
    /// `"judge"`, `"exec"`, `"transcript"`, `"clock"`, `"rand"`).
    pub fn from_name(name: &str) -> Result<Self, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("empty capability profile".to_string());
        }

        let lower = trimmed.to_ascii_lowercase();
        if !lower.contains(',') {
            return match lower.as_str() {
                "wot" => Ok(Self::WOT),
                "wot-ro" | "wot_ro" => Ok(Self::WOT_RO),
                "local" => Ok(Self::LOCAL),
                "full" | "all" => Ok(Self::ALL),
                "pure" => Ok(Self::PURE),
                "none" => Ok(Self::NONE),
                _ => Self::parse_token(&lower).map(Self),
            };
        }

        let mut bits: u16 = 0;
        for raw_tok in lower.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() {
                return Err(format!(
                    "empty capability token in profile `{trimmed}`"
                ));
            }
            let tok_bits = match tok {
                "wot" => Self::WOT.0,
                "wot-ro" | "wot_ro" => Self::WOT_RO.0,
                "local" => Self::LOCAL.0,
                "full" | "all" => Self::ALL.0,
                "pure" => Self::PURE.0,
                "none" => {
                    return Err(format!(
                        "`none` cannot be combined with other tokens in profile `{trimmed}`"
                    ));
                }
                _ => Self::parse_token(tok)?,
            };
            bits |= tok_bits;
        }
        Ok(Self(bits))
    }

    fn parse_token(tok: &str) -> Result<u16, String> {
        match tok {
            "vc" => Ok(Self::VC),
            "vc-write" | "vc_write" => Ok(Self::VC_WRITE),
            "repo" => Ok(Self::REPO),
            "work" => Ok(Self::WORK),
            "agents" => Ok(Self::AGENTS),
            "judge" => Ok(Self::JUDGE),
            "exec" => Ok(Self::EXEC),
            "transcript" => Ok(Self::TRANSCRIPT),
            "clock" => Ok(Self::CLOCK),
            "rand" => Ok(Self::RAND),
            _ => Err(format!("unknown capability profile or token `{tok}`")),
        }
    }
}

impl Default for CapProfile {
    #[inline]
    fn default() -> Self {
        Self::WOT
    }
}

impl fmt::Display for CapProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::WOT => return f.write_str("wot"),
            Self::WOT_RO => return f.write_str("wot-ro"),
            Self::LOCAL => return f.write_str("local"),
            Self::ALL => return f.write_str("all"),
            Self::PURE => return f.write_str("pure"),
            Self::NONE => return f.write_str("none"),
            _ => {}
        }

        const TOKENS: &[(u16, &str)] = &[
            (CapProfile::VC, "vc"),
            (CapProfile::VC_WRITE, "vc-write"),
            (CapProfile::REPO, "repo"),
            (CapProfile::WORK, "work"),
            (CapProfile::AGENTS, "agents"),
            (CapProfile::JUDGE, "judge"),
            (CapProfile::EXEC, "exec"),
            (CapProfile::TRANSCRIPT, "transcript"),
            (CapProfile::CLOCK, "clock"),
            (CapProfile::RAND, "rand"),
        ];

        let mut first = true;
        for &(bit, name) in TOKENS {
            if self.has(bit) {
                if !first {
                    f.write_str(",")?;
                }
                first = false;
                f.write_str(name)?;
            }
        }
        if first {
            f.write_str("none")?;
        }
        Ok(())
    }
}

impl Serialize for CapProfile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CapProfile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CapProfileVisitor;

        impl<'de> Visitor<'de> for CapProfileVisitor {
            type Value = CapProfile;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a capability profile string or u16 bitmask")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                CapProfile::from_name(v).map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u16::try_from(v)
                    .map(CapProfile::from_bits)
                    .map_err(|_| E::custom(format!("capability bitmask {v} exceeds u16 range")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u16::try_from(v)
                    .map(CapProfile::from_bits)
                    .map_err(|_| E::custom(format!("capability bitmask {v} out of u16 range")))
            }
        }

        deserializer.deserialize_any(CapProfileVisitor)
    }
}
