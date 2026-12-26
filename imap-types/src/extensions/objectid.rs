//! IMAP Extension for Object Identifiers (RFC 8474)
//!
//! This extends ...
//!
//! * [`MessageDataItemName`](crate::fetch::MessageDataItemName) with `EmailId` and `ThreadId`, and
//! * [`MessageDataItem`](crate::fetch::MessageDataItem) with the same.
//!
//! The `MAILBOXID` response code and status item are not typed yet.

use alloc::{borrow::Cow, string::String};
use core::fmt::{Debug, Formatter};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use bounded_static_derive::ToStatic;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::error::{ValidationError, ValidationErrorKind};

/// An identifier a server gives to a message, a thread or a mailbox.
///
/// ```abnf
/// objectid = 1*255(ALPHA / DIGIT / "_" / "-")
///            ; characters in object identifiers are case
///            ; significant
/// ```
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String"))]
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Hash, ToStatic)]
pub struct ObjectId<'a>(Cow<'a, str>);

impl Debug for ObjectId<'_> {
    fn fmt(&self, f: &mut Formatter) -> core::fmt::Result {
        write!(f, "ObjectId({:?})", self.0)
    }
}

impl<'a> ObjectId<'a> {
    /// Validates if value conforms to objectid's ABNF definition.
    pub fn validate(value: impl AsRef<[u8]>) -> Result<(), ValidationError> {
        let value = value.as_ref();

        if value.is_empty() {
            return Err(ValidationError::new(ValidationErrorKind::Empty));
        }

        if value.len() > 255 {
            return Err(ValidationError::new(ValidationErrorKind::Invalid));
        }

        if let Some(at) = value.iter().position(|b| !is_objectid_char(*b)) {
            return Err(ValidationError::new(ValidationErrorKind::InvalidByteAt {
                byte: value[at],
                at,
            }));
        };

        Ok(())
    }

    /// Returns a reference to the inner value.
    pub fn inner(&self) -> &str {
        self.0.as_ref()
    }

    /// Consumes the object identifier, returning the inner value.
    pub fn into_inner(self) -> Cow<'a, str> {
        self.0
    }
}

/// Whether `byte` may be part of an object identifier.
pub fn is_objectid_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

impl<'a> TryFrom<&'a str> for ObjectId<'a> {
    type Error = ValidationError;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        Self::validate(value)?;

        Ok(Self(Cow::Borrowed(value)))
    }
}

impl TryFrom<String> for ObjectId<'_> {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;

        Ok(Self(Cow::Owned(value)))
    }
}

impl AsRef<str> for ObjectId<'_> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for ObjectId<'a> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match Self::try_from(<&str>::arbitrary(u)?) {
            Ok(passed) => Ok(passed),
            Err(_) => Err(arbitrary::Error::IncorrectFormat),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conversion() {
        assert!(ObjectId::try_from("M6d99ac3275bb4e").is_ok());
        assert!(ObjectId::try_from("F2212ea87-6097-4256-9d51-71338625").is_ok());
        assert!(ObjectId::try_from("a_b-C1").is_ok());

        assert!(ObjectId::try_from("").is_err());
        assert!(ObjectId::try_from("a b").is_err());
        assert!(ObjectId::try_from("a(b").is_err());
        assert!(ObjectId::try_from("a".repeat(255)).is_ok());
        assert!(ObjectId::try_from("a".repeat(256)).is_err());
    }
}
