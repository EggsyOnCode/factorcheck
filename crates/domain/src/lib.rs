//! FactorCheck domain core (SRS 3, 5, 6.1; interface freeze S0b).
//!
//! Pure Rust: std plus the SRS 6.1 allowlist `sha2`, `thiserror`, `regex` (D-40), `serde` derive (D-46) and
//! `hmac` (D-41) (SRS 6.1, NFR-04, archtest rule 1). No clock reads (the
//! current instant is always a parameter, SRS 1.4), no floats (NFR-03), `BTreeMap` never `HashMap`
//! (NFR-02), no `unsafe`. Context modules use `shared` and `events` only, never each other (SRS 6.3 rules 1
//! and 2); anything two contexts both need lives in `shared`.
//!
//! STAGE 0 FREEZE. Everything public here is a frozen shape. Bodies that carry behaviour are
//! `todo!("<lane>: <spec ID>")` and are implemented by the named lane. A lane may add private fields,
//! private helpers and new public items, but may not change a frozen signature, variant list, error `code()`
//! string or wire form; a needed change halts the lane and becomes a decision.
//!
//! Frozen-shape conventions:
//! - Value objects have private fields, constructors returning `Result<T, DomainError>` and read accessors
//!   (SRS 3.3). Constructor parameters carry a leading underscore only because the body is `todo!`; the
//!   implementing lane renames them without changing the signature.
//! - State and value sets are string enums with `as_str`/`parse` (`ALL` lists the variants).
//! - Every error enum has a stable `code()` of the form `<context>.<snake_case_variant>`.
//! - serde (D-46): plain data structs derive `Serialize`/`Deserialize`. A value object with an invariant
//!   deserializes through its constructor (`#[serde(try_from = ...)]`), so an invalid value can never be
//!   built from the wire. Fixed-size byte types and string enums use their hex and string forms.

/// Declares a string enum (domain states and value sets are string enums, never literal unions).
/// Generates the enum, `ALL`, `as_str` and `parse`. The string is the stable wire and storage form.
macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $text:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [$name] = &[ $( $name::$variant ),+ ];

            /// Stable wire and storage string of this variant.
            pub fn as_str(self) -> &'static str {
                match self { $( $name::$variant => $text ),+ }
            }

            /// Inverse of [`Self::as_str`]; `None` for an unknown string.
            pub fn parse(text: &str) -> Option<$name> {
                match text { $( $text => Some($name::$variant), )+ _ => None }
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                $name::parse(&text).ok_or_else(|| {
                    <D::Error as serde::de::Error>::custom(format!(
                        "unknown {} value `{}`",
                        stringify!($name),
                        text
                    ))
                })
            }
        }
    };
}

/// Declares a fixed-size opaque byte value object (private field, hex form, slice constructor).
/// Pass `#[derive(Debug)]` in the attributes for types whose Debug output may show all bytes.
macro_rules! fixed_bytes {
    ( $(#[$meta:meta])* $name:ident, $len:literal ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Byte length of this type.
            pub const LEN: usize = $len;

            /// Wraps raw bytes; every byte string of this length is valid.
            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw bytes.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Builds from a slice; fails with `DomainError::InvalidLength` on a wrong length.
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, $crate::shared::DomainError> {
                let array: [u8; $len] = bytes
                    .try_into()
                    .map_err(|_| $crate::shared::DomainError::InvalidLength)?;
                Ok(Self(array))
            }

            /// Lowercase hex, twice the byte length (wire form, docs/wire/encoding.md).
            pub fn to_hex(&self) -> String {
                $crate::shared::encode_hex(&self.0)
            }

            /// Parses lowercase or uppercase hex of exactly the right length.
            pub fn from_hex(text: &str) -> Result<Self, $crate::shared::DomainError> {
                if text.len() != $len * 2 {
                    return Err($crate::shared::DomainError::InvalidLength);
                }
                let bytes = $crate::shared::decode_hex(text)?;
                Self::try_from_slice(&bytes)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::from_hex(&text).map_err(<D::Error as serde::de::Error>::custom)
            }
        }
    };
}

pub mod shared;

pub mod events;

pub mod receivables;

pub mod evidence;

pub mod financing;

pub mod registry;

pub mod reconciliation;

pub mod program;

pub mod participants;
