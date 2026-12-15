//! SRS 3.3 / FR-INV-02 / NFR-03: serde wire glue of the shared value objects (docs/wire/encoding.md).
//!
//! The domain crate may not depend on a JSON crate (NFR-04, D-s1-l1a test-support note), so these tests
//! round-trip through a tiny in-test value tree built on serde's own traits.

use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerKind, KeyEpoch, LeafIndex, Money, PoNumber, SignedMoney, Tag,
    TreeSize,
};
use serde::de::value::{Error as VErr, MapDeserializer};
use serde::de::{self, IntoDeserializer, Visitor};
use serde::ser::{self, Impossible, Serialize, SerializeStruct};
use serde::Deserialize;

/// Minimal self-describing value tree.
#[derive(Debug, Clone, PartialEq)]
enum V {
    Str(String),
    Uint(u64),
    Map(Vec<(String, V)>),
}

fn s(x: &str) -> V {
    V::Str(x.to_string())
}

fn map(fields: &[(&str, V)]) -> V {
    V::Map(
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    )
}

impl<'de> de::Deserializer<'de> for V {
    type Error = VErr;
    fn deserialize_any<W: Visitor<'de>>(self, visitor: W) -> Result<W::Value, VErr> {
        match self {
            V::Str(x) => visitor.visit_string(x),
            V::Uint(x) => visitor.visit_u64(x),
            V::Map(m) => visitor.visit_map(MapDeserializer::new(m.into_iter())),
        }
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

impl<'de> IntoDeserializer<'de, VErr> for V {
    type Deserializer = V;
    fn into_deserializer(self) -> V {
        self
    }
}

fn from_v<T: for<'de> Deserialize<'de>>(v: V) -> Result<T, VErr> {
    T::deserialize(v)
}

struct Ser;
struct StructSer(Vec<(String, V)>);

impl SerializeStruct for StructSer {
    type Ok = V;
    type Error = VErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), VErr> {
        self.0.push((key.to_string(), value.serialize(Ser)?));
        Ok(())
    }
    fn end(self) -> Result<V, VErr> {
        Ok(V::Map(self.0))
    }
}

fn unsupported<T>() -> Result<T, VErr> {
    Err(<VErr as ser::Error>::custom(
        "unsupported in test serializer",
    ))
}

macro_rules! unsupported_methods {
    ($($name:ident($($arg:ty),*);)*) => {
        $(fn $name(self, $(_: $arg),*) -> Result<V, VErr> { unsupported() })*
    };
}

impl ser::Serializer for Ser {
    type Ok = V;
    type Error = VErr;
    type SerializeSeq = Impossible<V, VErr>;
    type SerializeTuple = Impossible<V, VErr>;
    type SerializeTupleStruct = Impossible<V, VErr>;
    type SerializeTupleVariant = Impossible<V, VErr>;
    type SerializeMap = Impossible<V, VErr>;
    type SerializeStruct = StructSer;
    type SerializeStructVariant = Impossible<V, VErr>;

    fn serialize_str(self, v: &str) -> Result<V, VErr> {
        Ok(V::Str(v.to_string()))
    }
    fn serialize_u32(self, v: u32) -> Result<V, VErr> {
        Ok(V::Uint(u64::from(v)))
    }
    fn serialize_u64(self, v: u64) -> Result<V, VErr> {
        Ok(V::Uint(v))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<V, VErr> {
        value.serialize(self)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<V, VErr> {
        Ok(V::Str(variant.to_string()))
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<StructSer, VErr> {
        Ok(StructSer(Vec::new()))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<V, VErr> {
        value.serialize(self)
    }
    unsupported_methods! {
        serialize_bool(bool);
        serialize_i8(i8);
        serialize_i16(i16);
        serialize_i32(i32);
        serialize_i64(i64);
        serialize_u8(u8);
        serialize_u16(u16);
        serialize_f32(f32);
        serialize_f64(f64);
        serialize_char(char);
        serialize_bytes(&[u8]);
        serialize_none();
        serialize_unit();
        serialize_unit_struct(&'static str);
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<V, VErr> {
        unsupported()
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
    fn serialize_tuple(self, _: usize) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Impossible<V, VErr>, VErr> {
        unsupported()
    }
}

fn to_v<T: Serialize>(t: &T) -> V {
    t.serialize(Ser).expect("serialize")
}

#[test]
fn nfr_03_money_serializes_minor_as_decimal_string_and_round_trips() {
    let m = Money::usd(123_456_789_012_345_678_901_234_567_890).expect("money");
    let v = to_v(&m);
    assert_eq!(
        v,
        map(&[
            ("currency", s("USD")),
            ("minor", s("123456789012345678901234567890"))
        ])
    );
    assert_eq!(from_v::<Money>(v).expect("de"), m);
}

#[test]
fn nfr_03_signed_money_round_trips_negative_minor() {
    let m = SignedMoney::new(-250, Currency::Usd);
    let v = to_v(&m);
    assert_eq!(v, map(&[("currency", s("USD")), ("minor", s("-250"))]));
    let back = from_v::<SignedMoney>(v).expect("de");
    assert_eq!(back, m);
    assert_eq!(back.minor(), -250);
}

#[test]
fn fr_inv_02_money_rejects_non_integer_and_negative_minor() {
    for minor in ["1.5", "abc", "", "1e3"] {
        let v = map(&[("currency", s("USD")), ("minor", s(minor))]);
        assert!(
            from_v::<Money>(v.clone()).is_err(),
            "minor {minor:?} must be rejected"
        );
        assert!(
            from_v::<SignedMoney>(v).is_err(),
            "signed minor {minor:?} must be rejected"
        );
    }
    let neg = map(&[("currency", s("USD")), ("minor", s("-1"))]);
    assert!(
        from_v::<Money>(neg).is_err(),
        "negative Money must be rejected"
    );
}

#[test]
fn fr_inv_02_customer_id_wire_round_trip_and_rejection() {
    let id = CustomerId::new(CustomerKind::Ein, "123456789").expect("id");
    let v = to_v(&id);
    assert_eq!(v, map(&[("kind", s("ein")), ("digits", s("123456789"))]));
    assert_eq!(from_v::<CustomerId>(v).expect("de"), id);
    for digits in ["12345678", "12345678a", "1234567890"] {
        let v = map(&[("kind", s("duns")), ("digits", s(digits))]);
        assert!(
            from_v::<CustomerId>(v).is_err(),
            "digits {digits:?} must be rejected"
        );
    }
}

#[test]
fn srs_3_3_po_number_serializes_as_plain_string() {
    let po = PoNumber::new("PO-7").expect("po");
    let v = to_v(&po);
    assert_eq!(v, s("PO-7"));
    assert_eq!(from_v::<PoNumber>(v).expect("de"), po);
    assert!(from_v::<PoNumber>(s("")).is_err());
}

#[test]
fn srs_3_3_tag_wire_round_trip_and_getters() {
    let mut bytes = [0u8; 32];
    bytes[0] = 0xab;
    bytes[31] = 0x01;
    let tag = Tag::new(bytes, KeyEpoch::new(7));
    assert_eq!(tag.value(), &bytes);
    assert_eq!(tag.epoch().get(), 7);
    let v = to_v(&tag);
    let V::Map(fields) = &v else {
        panic!("tag must serialize as a map")
    };
    assert_eq!(fields[1], ("epoch".to_string(), V::Uint(7)));
    let V::Str(hex) = &fields[0].1 else {
        panic!("value must be a hex string")
    };
    assert_eq!(hex.len(), 64);
    assert!(hex.starts_with("ab") && hex.ends_with("01"));
    let back = from_v::<Tag>(v).expect("de");
    assert_eq!(back.value(), &bytes);
    assert_eq!(back.epoch(), KeyEpoch::new(7));
}

#[test]
fn srs_3_3_leaf_index_and_tree_size_getters() {
    assert_eq!(LeafIndex::new(42).get(), 42);
    assert_eq!(TreeSize::new(u64::MAX).get(), u64::MAX);
    assert_eq!(to_v(&LeafIndex::new(5)), V::Uint(5));
    assert_eq!(from_v::<TreeSize>(V::Uint(9)).expect("de").get(), 9);
}
