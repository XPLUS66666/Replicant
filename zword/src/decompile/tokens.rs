//! Output tokens of the native pipeline's pseudocode.
//!
//! A token is a byte range of one pseudocode line with the instructions it
//! was derived from and the basis of that derivation. Lines hold many
//! tokens, so a token is stored as a short array of numbers rather than as
//! an object:
//!
//! `[start, len, kind, origin, basis]`, followed, only when a token has
//! one of them, by a flag word and then the flagged fields in flag order:
//! bit 0 the origin set was cut to its size bound (no field), bit 1 an
//! entity as `kind, value`, bit 2 an assumption identifier.
//!
//! `kind` and `basis` are the positions of the variants below, which are
//! therefore append-only.

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::origin::{AssumptionId, Basis, OriginId};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Keyword,
    Local,
    Param,
    Global,
    Function,
    Import,
    Literal,
    String,
    Operator,
    Type,
    Field,
    Label,
    Intrinsic,
    Unknown,
    Punct,
}

const KINDS: [TokenKind; 15] = [
    TokenKind::Keyword,
    TokenKind::Local,
    TokenKind::Param,
    TokenKind::Global,
    TokenKind::Function,
    TokenKind::Import,
    TokenKind::Literal,
    TokenKind::String,
    TokenKind::Operator,
    TokenKind::Type,
    TokenKind::Field,
    TokenKind::Label,
    TokenKind::Intrinsic,
    TokenKind::Unknown,
    TokenKind::Punct,
];

const BASES: [Basis; 4] = [
    Basis::Observed,
    Basis::Derived,
    Basis::Assumed,
    Basis::Unknown,
];

const FLAG_TRUNCATED: u64 = 1;
const FLAG_ENTITY: u64 = 2;
const FLAG_ASSUMPTION: u64 = 4;
const ADDRESS_ENTITY: u64 = 2;

/// Keep high virtual addresses exact on the JSON wire without changing the
/// stored tuple or the representation of small entity values.
pub(crate) fn encode_wide_token_addresses(tokens: &mut serde_json::Value) {
    let Some(tokens) = tokens.as_array_mut() else {
        return;
    };
    for token in tokens {
        if token[5]
            .as_u64()
            .is_some_and(|flags| flags & FLAG_ENTITY != 0)
            && token[6] == ADDRESS_ENTITY
            && let Some(value) = token.get_mut(7)
            && value.as_u64().is_some_and(|address| address >= (1 << 53))
        {
            crate::mcp_json::encode_address(value);
        }
    }
}

/// What a token names, when it names something addressable.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntityRef {
    /// An HIR value.
    Value { id: u32 },
    /// A recovered variable.
    Variable { id: u32 },
    /// A code or data address in the image.
    Address { address: u64 },
}

/// One token of a pseudocode line with its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Byte range within `SourceLine::text`.
    pub start: u32,
    pub len: u16,
    pub kind: TokenKind,
    /// Instructions this token was derived from: an identifier into the
    /// artifact's origin table.
    pub origin: OriginId,
    pub basis: Basis,
    /// The origin set was cut to its size bound.
    pub origin_truncated: bool,
    pub entity: Option<EntityRef>,
    pub assumption: Option<AssumptionId>,
}

/// Numeric fields shared by JSON and the compact pseudocode chunk encoding.
pub(crate) struct TokenWireFields {
    pub kind: u64,
    pub basis: u64,
    pub flags: u64,
    pub entity: Option<(u64, u64)>,
}

impl Token {
    pub(crate) fn wire_fields(&self) -> TokenWireFields {
        let kind = KINDS
            .iter()
            .position(|kind| *kind == self.kind)
            .unwrap_or(0) as u64;
        let basis = BASES
            .iter()
            .position(|basis| *basis == self.basis)
            .unwrap_or(0) as u64;
        let mut flags = 0;
        if self.origin_truncated {
            flags |= FLAG_TRUNCATED;
        }
        let entity = self.entity.map(|entity| match entity {
            EntityRef::Value { id } => (0, u64::from(id)),
            EntityRef::Variable { id } => (1, u64::from(id)),
            EntityRef::Address { address } => (ADDRESS_ENTITY, address),
        });
        if entity.is_some() {
            flags |= FLAG_ENTITY;
        }
        if self.assumption.is_some() {
            flags |= FLAG_ASSUMPTION;
        }
        TokenWireFields {
            kind,
            basis,
            flags,
            entity,
        }
    }
}

impl Serialize for Token {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = self.wire_fields();
        let mut sequence = serializer.serialize_seq(None)?;
        sequence.serialize_element(&self.start)?;
        sequence.serialize_element(&self.len)?;
        sequence.serialize_element(&fields.kind)?;
        sequence.serialize_element(&self.origin)?;
        sequence.serialize_element(&fields.basis)?;
        if fields.flags != 0 {
            sequence.serialize_element(&fields.flags)?;
            if let Some((kind, value)) = fields.entity {
                sequence.serialize_element(&kind)?;
                sequence.serialize_element(&value)?;
            }
            if let Some(assumption) = self.assumption {
                sequence.serialize_element(&assumption)?;
            }
        }
        sequence.end()
    }
}

struct TokenVisitor;

impl<'de> Visitor<'de> for TokenVisitor {
    type Value = Token;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a token array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Token, A::Error> {
        fn next<'de, A: SeqAccess<'de>>(sequence: &mut A, index: usize) -> Result<u64, A::Error> {
            sequence
                .next_element::<u64>()?
                .ok_or_else(|| de::Error::invalid_length(index, &"a longer token array"))
        }
        let range = |value: u64, what: &'static str| -> Result<u32, A::Error> {
            u32::try_from(value)
                .map_err(|_| de::Error::custom(format!("token {what} out of range")))
        };
        let start = range(next(&mut sequence, 0)?, "start")?;
        let len = u16::try_from(next(&mut sequence, 1)?)
            .map_err(|_| de::Error::custom("token length out of range"))?;
        let kind = *KINDS
            .get(next(&mut sequence, 2)? as usize)
            .ok_or_else(|| de::Error::custom("unknown token kind"))?;
        let origin = range(next(&mut sequence, 3)?, "origin")?;
        let basis = *BASES
            .get(next(&mut sequence, 4)? as usize)
            .ok_or_else(|| de::Error::custom("unknown token basis"))?;
        let mut token = Token {
            start,
            len,
            kind,
            origin,
            basis,
            origin_truncated: false,
            entity: None,
            assumption: None,
        };
        let Some(flags) = sequence.next_element::<u64>()? else {
            return Ok(token);
        };
        if flags == 0 || flags & !(FLAG_TRUNCATED | FLAG_ENTITY | FLAG_ASSUMPTION) != 0 {
            return Err(de::Error::custom("invalid token flags"));
        }
        token.origin_truncated = flags & FLAG_TRUNCATED != 0;
        if flags & FLAG_ENTITY != 0 {
            let kind = next(&mut sequence, 6)?;
            let value = next(&mut sequence, 7)?;
            token.entity = Some(match kind {
                0 => EntityRef::Value {
                    id: range(value, "entity")?,
                },
                1 => EntityRef::Variable {
                    id: range(value, "entity")?,
                },
                ADDRESS_ENTITY => EntityRef::Address { address: value },
                _ => return Err(de::Error::custom("unknown token entity kind")),
            });
        }
        if flags & FLAG_ASSUMPTION != 0 {
            token.assumption = Some(range(next(&mut sequence, 8)?, "assumption")?);
        }
        if sequence.next_element::<u64>()?.is_some() {
            return Err(de::Error::custom("token array is too long"));
        }
        Ok(token)
    }
}

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(TokenVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        Token {
            start: 4,
            len: 10,
            kind: TokenKind::Operator,
            origin: 7,
            basis: Basis::Derived,
            origin_truncated: false,
            entity: None,
            assumption: None,
        }
    }

    #[test]
    fn a_plain_token_is_five_numbers_in_the_documented_order() {
        // Operator is the ninth kind (index 8) and Derived the second
        // basis (index 1), counted from the declarations above.
        assert_eq!(serde_json::to_string(&token()).unwrap(), "[4,10,8,7,1]");
        let back: Token = serde_json::from_str("[4,10,8,7,1]").unwrap();
        assert_eq!(back, token());
    }

    #[test]
    fn flagged_fields_follow_in_flag_order_and_round_trip() {
        let cases = [
            (
                Token {
                    origin_truncated: true,
                    ..token()
                },
                "[4,10,8,7,1,1]",
            ),
            (
                Token {
                    entity: Some(EntityRef::Address {
                        address: 0x1_4000_1000,
                    }),
                    kind: TokenKind::Import,
                    basis: Basis::Observed,
                    ..token()
                },
                "[4,10,5,7,0,2,2,5368713216]",
            ),
            (
                Token {
                    entity: Some(EntityRef::Variable { id: 3 }),
                    assumption: Some(2),
                    origin_truncated: true,
                    basis: Basis::Assumed,
                    kind: TokenKind::Local,
                    ..token()
                },
                "[4,10,1,7,2,7,1,3,2]",
            ),
            (
                Token {
                    assumption: Some(0),
                    basis: Basis::Unknown,
                    kind: TokenKind::Punct,
                    ..token()
                },
                "[4,10,14,7,3,4,0]",
            ),
        ];
        for (token, text) in cases {
            assert_eq!(serde_json::to_string(&token).unwrap(), text);
            assert_eq!(serde_json::from_str::<Token>(text).unwrap(), token);
        }
    }

    #[test]
    fn malformed_token_arrays_are_rejected() {
        for text in [
            "[]",
            "[4,10,8,7]",
            "[4,10,99,7,1]",
            "[4,10,8,7,9]",
            "[4,70000,8,7,1]",
            "[4,10,8,7,1,0]",
            "[4,10,8,7,1,8]",
            "[4,10,8,7,1,2,1]",
            "[4,10,8,7,1,2,9,1]",
            "[4,10,8,7,1,1,5]",
            "{\"start\":4}",
        ] {
            assert!(serde_json::from_str::<Token>(text).is_err(), "{text}");
        }
    }
}
