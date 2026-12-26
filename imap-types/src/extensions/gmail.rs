//! Gmail's IMAP extensions (`X-GM-EXT-1`)
//!
//! Gmail gives every message an id of its own, the id of the thread it is in, and its labels:
//!
//! ```imap
//! C: A1 UID FETCH 1:* (X-GM-MSGID X-GM-THRID X-GM-LABELS)
//! S: * 1 FETCH (X-GM-THRID 1278455344230334865 X-GM-MSGID 1278455344230334865 X-GM-LABELS (\Inbox \Sent Important "Muy Importante") UID 5)
//! ```
//!
//! See <https://developers.google.com/workspace/gmail/imap/imap-extensions>.
//!
//! This extends ...
//!
//! * [`MessageDataItemName`](crate::fetch::MessageDataItemName) with `GmailMessageId`,
//!   `GmailThreadId` and `GmailLabels`, and
//! * [`MessageDataItem`](crate::fetch::MessageDataItem) with the same.

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;
use bounded_static_derive::ToStatic;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::core::{AString, Atom};

/// One of a message's labels.
///
/// A label's name is in modified UTF-7, as a mailbox's is.
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", content = "content"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub enum GmailLabel<'a> {
    /// One of Gmail's own, without its leading backslash: `\Inbox`, `\Sent`, `\Important`,
    /// `\Starred`, `\Draft`, ...
    System(Atom<'a>),
    /// One the person made.
    User(AString<'a>),
}
