//! RFC 8785 serialization of I-JSON values. Object names sort by UTF-16 code units.
//!
//! Object names must already be unique. Numeric checks apply to the Serde input:
//! a float already converted to `serde_json::Value::Null` is indistinguishable from null.
//! Opaque `serde_json` raw values and arbitrary-precision number encodings are rejected.

use serde::{ser, Serialize, Serializer};
use serde_json::Error;
use std::fmt::Display;

pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json_canonicalizer::to_vec(&Checked::<_, false>(value))
}

pub fn to_jcs_string<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json_canonicalizer::to_string(&Checked::<_, false>(value))
}

/// Protocol numbers are integers. Reject values outside the I-JSON safe integer
/// range rather than sign two distinct sequence numbers as the same JCS bytes.
pub(crate) fn protocol_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json_canonicalizer::to_vec(&Checked::<_, true>(value))
}

// A checked value installs a checked serializer; each compound wraps its children in turn.
struct Checked<T, const PROTOCOL: bool>(T);

impl<T: Serialize, const PROTOCOL: bool> Serialize for Checked<T, PROTOCOL> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(Checked::<_, PROTOCOL>(serializer))
    }
}

macro_rules! forward {
    ($method:ident($($arg:ident: $ty:ty),*)) => {
        fn $method(self $(, $arg: $ty)*) -> Result<Self::Ok, Self::Error> {
            self.0.$method($($arg),*)
        }
    };
}

fn safe_integer<S: Serializer>(serializer: S, value: impl TryInto<i64>) -> Result<S::Ok, S::Error> {
    match value.try_into() {
        Ok(n) if n.unsigned_abs() <= MAX_SAFE_INTEGER => serializer.serialize_i64(n),
        _ => Err(ser::Error::custom("expected an I-JSON safe integer")),
    }
}

macro_rules! integer {
    ($method:ident, $ty:ty) => {
        fn $method(self, value: $ty) -> Result<Self::Ok, Self::Error> {
            if PROTOCOL {
                safe_integer(self.0, value)
            } else {
                self.0.$method(value)
            }
        }
    };
}

macro_rules! float {
    ($method:ident, $ty:ty) => {
        fn $method(self, value: $ty) -> Result<Self::Ok, Self::Error> {
            if PROTOCOL {
                Err(ser::Error::custom("expected an I-JSON safe integer"))
            } else if !value.is_finite() {
                Err(ser::Error::custom("non-finite JCS number"))
            } else {
                self.0.$method(value)
            }
        }
    };
}

macro_rules! compound {
    ($kind:ident, $method:ident($($arg:ident: $ty:ty),*)) => {
        type $kind = Checked<S::$kind, PROTOCOL>;

        fn $method(self, $($arg: $ty),*) -> Result<Self::$kind, Self::Error> {
            self.0.$method($($arg),*).map(Checked::<_, PROTOCOL>)
        }
    };
}

impl<S: Serializer, const PROTOCOL: bool> Serializer for Checked<S, PROTOCOL> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeStruct = Checked<S::SerializeStruct, PROTOCOL>;

    forward!(serialize_bool(v: bool));
    forward!(serialize_i8(v: i8));
    forward!(serialize_i16(v: i16));
    forward!(serialize_i32(v: i32));
    integer!(serialize_i64, i64);
    integer!(serialize_i128, i128);
    forward!(serialize_u8(v: u8));
    forward!(serialize_u16(v: u16));
    forward!(serialize_u32(v: u32));
    integer!(serialize_u64, u64);
    integer!(serialize_u128, u128);
    float!(serialize_f32, f32);
    float!(serialize_f64, f64);
    forward!(serialize_char(v: char));
    forward!(serialize_str(v: &str));
    forward!(serialize_bytes(v: &[u8]));
    forward!(serialize_none());
    forward!(serialize_unit());
    forward!(serialize_unit_struct(name: &'static str));
    forward!(serialize_unit_variant(name: &'static str, index: u32, variant: &'static str));

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_some(&Checked::<_, PROTOCOL>(value))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0
            .serialize_newtype_struct(name, &Checked::<_, PROTOCOL>(value))
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0
            .serialize_newtype_variant(name, index, variant, &Checked::<_, PROTOCOL>(value))
    }

    compound!(SerializeSeq, serialize_seq(len: Option<usize>));
    compound!(SerializeTuple, serialize_tuple(len: usize));
    compound!(
        SerializeTupleStruct,
        serialize_tuple_struct(name: &'static str, len: usize)
    );
    compound!(
        SerializeTupleVariant,
        serialize_tuple_variant(name: &'static str, index: u32, variant: &'static str, len: usize)
    );
    compound!(SerializeMap, serialize_map(len: Option<usize>));
    compound!(
        SerializeStructVariant,
        serialize_struct_variant(name: &'static str, index: u32, variant: &'static str, len: usize)
    );

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        // serde_json interprets these struct payloads as JSON without visiting the numbers inside.
        if matches!(
            name,
            "$serde_json::private::RawValue" | "$serde_json::private::Number"
        ) {
            return Err(ser::Error::custom("unsupported opaque serde_json value"));
        }
        self.0
            .serialize_struct(name, len)
            .map(Checked::<_, PROTOCOL>)
    }

    fn collect_str<T: ?Sized + Display>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        self.0.collect_str(value)
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

// The default collect_seq, collect_map, and serialize_entry use these checked methods too.
macro_rules! compound_values {
    ($kind:ident, $($method:ident($($arg:ident: $ty:ty),*)),+) => {
        impl<C: ser::$kind, const PROTOCOL: bool> ser::$kind for Checked<C, PROTOCOL> {
            type Ok = C::Ok;
            type Error = C::Error;

            $(
                fn $method<T: ?Sized + Serialize>(
                    &mut self,
                    $($arg: $ty,)*
                    value: &T,
                ) -> Result<(), Self::Error> {
                    self.0.$method($($arg,)* &Checked::<_, PROTOCOL>(value))
                }
            )+

            fn end(self) -> Result<Self::Ok, Self::Error> {
                self.0.end()
            }
        }
    };
}

compound_values!(SerializeSeq, serialize_element());
compound_values!(SerializeTuple, serialize_element());
compound_values!(SerializeTupleStruct, serialize_field());
compound_values!(SerializeTupleVariant, serialize_field());
compound_values!(SerializeMap, serialize_key(), serialize_value());
compound_values!(SerializeStruct, serialize_field(key: &'static str));
compound_values!(SerializeStructVariant, serialize_field(key: &'static str));

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    fn rejected_by_all<T: Serialize>(value: &T) {
        assert!(to_jcs_bytes(value).is_err());
        assert!(to_jcs_string(value).is_err());
        assert!(protocol_bytes(value).is_err());
    }

    #[test]
    fn rfc8785_primitive_serialization() {
        let input = r#"{
          "numbers": [333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],
          "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
          "literals": [null,true,false]
        }"#;
        let expected = concat!(
            r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":""#,
            "\u{20ac}",
            r#"$\u000f\nA'B\"\\\\\"/"}"#
        );
        let value: Value = serde_json::from_str(input).unwrap();
        assert_eq!(to_jcs_string(&value).unwrap(), expected);
        assert_eq!(to_jcs_bytes(&value).unwrap(), expected.as_bytes());
    }

    #[test]
    fn rfc8785_property_names_sort_as_unescaped_utf16() {
        let input =
            r#"{"\u20ac":5,"\r":1,"\ufb33":7,"1":2,"\ud83d\ude00":6,"\u0080":3,"\u00f6":4}"#;
        let expected = concat!(
            r#"{"\r":1,"1":2,""#,
            "\u{80}",
            r#"":3,""#,
            "\u{f6}",
            r#"":4,""#,
            "\u{20ac}",
            r#"":5,""#,
            "\u{1f600}",
            r#"":6,""#,
            "\u{fb33}",
            r#"":7}"#
        );
        let value: Value = serde_json::from_str(input).unwrap();
        assert_eq!(to_jcs_string(&value).unwrap(), expected);
        assert_eq!(protocol_bytes(&value).unwrap(), expected.as_bytes());
    }

    #[test]
    fn recursively_sorts_objects_without_reordering_arrays() {
        let value = json!({"z": 0, "a": [{"b": 1, "a": 2}, 3, 1]});
        assert_eq!(
            to_jcs_string(&value).unwrap(),
            r#"{"a":[{"a":2,"b":1},3,1],"z":0}"#
        );
    }

    #[test]
    fn nonfinite_floats_do_not_become_null() {
        #[derive(Serialize)]
        struct Samples<T> {
            data: Vec<Option<T>>,
        }

        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            rejected_by_all(&n);
            rejected_by_all(&Samples {
                data: vec![Some(n)],
            });
        }
        for n in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            rejected_by_all(&n);
            rejected_by_all(&BTreeMap::from([("samples", [n])]));
        }

        let null = Samples {
            data: vec![None::<f64>],
        };
        let expected = r#"{"data":[null]}"#;
        assert_eq!(to_jcs_string(&null).unwrap(), expected);
        assert_eq!(protocol_bytes(&null).unwrap(), expected.as_bytes());
    }

    #[test]
    fn protocol_rejects_even_finite_float_variants() {
        #[derive(Serialize)]
        struct Sample(f32);
        #[derive(Serialize)]
        struct Pair(u8, f64);
        #[derive(Serialize)]
        enum Reading {
            Newtype(Sample),
            Tuple(bool, f64),
            Struct { pair: Pair },
        }

        for reading in [
            Reading::Newtype(Sample(-0.0)),
            Reading::Tuple(true, 1.0),
            Reading::Struct { pair: Pair(0, 0.5) },
        ] {
            assert!(to_jcs_bytes(&reading).is_ok());
            assert!(protocol_bytes(&reading).is_err());
        }
    }

    #[test]
    fn protocol_integers_do_not_alias_under_jcs_number_formatting() {
        fn check<T: Serialize>(limit: T, outside: [T; 2], expected: &[u8]) {
            assert_eq!(protocol_bytes(&limit).unwrap(), expected);
            for n in outside {
                assert!(protocol_bytes(&[n]).is_err());
            }
        }

        let positive = b"9007199254740991";
        let negative = b"-9007199254740991";
        let signed = (1_i64 << 53) - 1;
        let unsigned = (1_u64 << 53) - 1;
        check(signed, [signed + 1, i64::MAX], positive);
        check(-signed, [-signed - 1, i64::MIN], negative);
        check(unsigned, [unsigned + 1, u64::MAX], positive);
        let signed = i128::from(signed);
        let unsigned = u128::from(unsigned);
        check(signed, [signed + 1, i128::MAX], positive);
        check(-signed, [-signed - 1, i128::MIN], negative);
        check(unsigned, [unsigned + 1, u128::MAX], positive);
        assert!(protocol_bytes(&BTreeMap::from([(u64::MAX, false)])).is_err());
    }

    #[test]
    fn opaque_json_encodings_are_rejected() {
        struct Opaque(&'static str);

        impl Serialize for Opaque {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;

                let mut state = serializer.serialize_struct(self.0, 1)?;
                state.serialize_field(self.0, "9007199254740993")?;
                state.end()
            }
        }

        for name in [
            "$serde_json::private::RawValue",
            "$serde_json::private::Number",
        ] {
            rejected_by_all(&[Opaque(name)]);
        }
    }

    #[test]
    fn user_values_are_serialized_once() {
        use std::cell::Cell;

        struct Once(Cell<bool>);

        impl Serialize for Once {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                assert!(!self.0.replace(true), "duplicate Serialize call");
                serializer.serialize_u64(42)
            }
        }

        let input = || [Once(Cell::new(false))];
        let expected = "[42]";
        assert_eq!(to_jcs_bytes(&input()).unwrap(), expected.as_bytes());
        assert_eq!(to_jcs_string(&input()).unwrap(), expected);
        assert_eq!(protocol_bytes(&input()).unwrap(), expected.as_bytes());
    }
}
