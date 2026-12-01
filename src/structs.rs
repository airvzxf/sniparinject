//! The struct types that the settings can use, with their size.

use crate::value::Value;

/// The `size` of a `chars` struct that takes the bytes left in the body of a
/// variable length packet.
pub const REST_SIZE: &str = "rest";

/// The `type` of a struct that repeats its own `structs` until the end of
/// the body of a variable length packet, for example a list of items.
pub const REPEAT_TYPE: &str = "repeat";

/// A struct type of the settings. All the numbers are little endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructType {
    /// `char`: one byte, shown as bytes.
    Char,
    /// `signed char`.
    SignedChar,
    /// `unsigned char`.
    UnsignedChar,
    /// `bool`: one byte, true when it is not 0.
    Bool,
    /// `short`.
    Short,
    /// `unsigned short`.
    UnsignedShort,
    /// `int`.
    Int,
    /// `unsigned int`.
    UnsignedInt,
    /// `long`.
    Long,
    /// `unsigned long`.
    UnsignedLong,
    /// `half precision`: a float of 2 bytes.
    Half,
    /// `float`.
    Float,
    /// `double`.
    Double,
    /// `chars`: the given number of bytes.
    Chars(usize),
}

impl StructType {
    /// The type of a name of the settings, in any case.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_lowercase().as_str() {
            "char" => Self::Char,
            "signed char" => Self::SignedChar,
            "unsigned char" => Self::UnsignedChar,
            "bool" => Self::Bool,
            "short" => Self::Short,
            "unsigned short" => Self::UnsignedShort,
            "int" => Self::Int,
            "unsigned int" => Self::UnsignedInt,
            "long" => Self::Long,
            "unsigned long" => Self::UnsignedLong,
            "half precision" => Self::Half,
            "float" => Self::Float,
            "double" => Self::Double,
            "chars" => Self::Chars(1),
            _ => return None,
        })
    }

    /// The size of one value, in bytes.
    #[must_use]
    pub fn size(self) -> usize {
        match self {
            Self::Char | Self::SignedChar | Self::UnsignedChar | Self::Bool => 1,
            Self::Short | Self::UnsignedShort | Self::Half => 2,
            Self::Int | Self::UnsignedInt | Self::Float => 4,
            Self::Long | Self::UnsignedLong | Self::Double => 8,
            Self::Chars(size) => size,
        }
    }

    /// Read one value from the start of the bytes, which have its size.
    ///
    /// # Panics
    ///
    /// The bytes are shorter than the size of the type.
    #[must_use]
    pub fn read(self, bytes: &[u8]) -> Value {
        let array = |size: usize| -> [u8; 8] {
            let mut buffer = [0; 8];
            buffer[..size].copy_from_slice(&bytes[..size]);
            buffer
        };
        let [b0, b1, b2, b3, ..] = array(4.min(bytes.len()));
        match self {
            Self::Char => Value::Bytes(vec![b0]),
            Self::SignedChar => Value::Int(i8::from_le_bytes([b0]).into()),
            Self::UnsignedChar => Value::Int(b0.into()),
            Self::Bool => Value::Bool(b0 != 0),
            Self::Short => Value::Int(i16::from_le_bytes([b0, b1]).into()),
            Self::UnsignedShort => Value::Int(u16::from_le_bytes([b0, b1]).into()),
            Self::Int => Value::Int(i32::from_le_bytes([b0, b1, b2, b3]).into()),
            Self::UnsignedInt => Value::Int(u32::from_le_bytes([b0, b1, b2, b3]).into()),
            Self::Long => Value::Int(i64::from_le_bytes(array(8)).into()),
            Self::UnsignedLong => Value::Int(u64::from_le_bytes(array(8)).into()),
            Self::Half => Value::Float(half_to_f64(u16::from_le_bytes([b0, b1]))),
            Self::Float => Value::Float(f32::from_le_bytes([b0, b1, b2, b3]).into()),
            Self::Double => Value::Float(f64::from_le_bytes(array(8))),
            Self::Chars(size) => Value::Bytes(bytes[..size].to_vec()),
        }
    }
}

/// Convert a float of 2 bytes (IEEE 754 binary16) to a double.
fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    match exponent {
        0 => sign * fraction * 2_f64.powi(-24),
        0x1f if fraction == 0.0 => sign * f64::INFINITY,
        0x1f => f64::NAN,
        _ => sign * (1.0 + fraction / 1024.0) * 2_f64.powi(exponent - 15),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_little_endian() {
        assert_eq!(StructType::Short.read(&[0xfe, 0xff]).py_str(), "-2");
        assert_eq!(
            StructType::UnsignedLong.read(&[0xff; 8]).py_str(),
            "18446744073709551615"
        );
        assert_eq!(StructType::Bool.read(&[2]).py_str(), "True");
        assert_eq!(StructType::Char.read(b"A").py_str(), "b'A'");
        assert_eq!(
            StructType::from_name("Unsigned SHORT"),
            Some(StructType::UnsignedShort)
        );
    }

    #[test]
    fn half_floats() {
        assert_eq!(half_to_f64(0x3c00), 1.0);
        assert_eq!(half_to_f64(0xc000), -2.0);
        assert_eq!(half_to_f64(0x0001), 2_f64.powi(-24));
        assert!(half_to_f64(0x7e00).is_nan());
        assert_eq!(half_to_f64(0xfc00), f64::NEG_INFINITY);
    }
}
