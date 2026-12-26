//! FETCH items of extensions: Gmail (`X-GM-EXT-1`), PREVIEW (RFC 8970) and OBJECTID (RFC 8474).
//!
//! Each is behind its own feature. The two parsers here answer with an error for anything none
//! of the enabled extensions knows, so that they can stand in an `alt` with the base parsers.

use imap_types::fetch::{MessageDataItem, MessageDataItemName};

use crate::decode::IMAPResult;

/// ```abnf
/// ; Gmail
/// fetch-att =/ "X-GM-MSGID" / "X-GM-THRID" / "X-GM-LABELS"
///
/// ; RFC 8970
/// fetch-att =/ "PREVIEW" [SP "(" preview-mod *(SP preview-mod) ")"]
///
/// preview-mod = "LAZY"
///
/// ; RFC 8474
/// fetch-att =/ "EMAILID" / "THREADID"
/// ```
pub(crate) fn fetch_att_ext(input: &[u8]) -> IMAPResult<&[u8], MessageDataItemName> {
    #[cfg(feature = "ext_gmail")]
    match gmail::fetch_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    #[cfg(feature = "ext_preview")]
    match preview::fetch_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    #[cfg(feature = "ext_objectid")]
    match objectid::fetch_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    nom::combinator::fail(input)
}

/// ```abnf
/// ; Gmail
/// msg-att-static  =/ "X-GM-MSGID" SP number64 / "X-GM-THRID" SP number64
///
/// msg-att-dynamic =/ "X-GM-LABELS" SP "(" [gmail-label *(SP gmail-label)] ")"
///
/// gmail-label = "\" atom / astring
///
/// ; RFC 8970
/// msg-att-dynamic =/ "PREVIEW" SP nstring
///
/// ; RFC 8474
/// msg-att-static =/ "EMAILID" SP "(" objectid ")"
///
/// msg-att-static =/ "THREADID" SP ("(" objectid ")" / nil)
///
/// objectid = 1*255(ALPHA / DIGIT / "_" / "-")
/// ```
pub(crate) fn msg_att_ext(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
    #[cfg(feature = "ext_gmail")]
    match gmail::msg_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    #[cfg(feature = "ext_preview")]
    match preview::msg_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    #[cfg(feature = "ext_objectid")]
    match objectid::msg_att(input) {
        Err(nom::Err::Error(_)) => {}
        other => return other,
    }

    nom::combinator::fail(input)
}

#[cfg(feature = "ext_gmail")]
mod gmail {
    use abnf_core::streaming::sp;
    use imap_types::{
        extensions::gmail::GmailLabel,
        fetch::{MessageDataItem, MessageDataItemName},
    };
    use nom::{
        branch::alt,
        bytes::streaming::tag_no_case,
        character::streaming::char,
        combinator::{map, opt, value},
        multi::separated_list1,
        sequence::{delimited, preceded},
    };

    use crate::{
        core::{astring, atom, number64},
        decode::IMAPResult,
    };

    pub(super) fn fetch_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItemName> {
        alt((
            value(
                MessageDataItemName::GmailMessageId,
                tag_no_case(b"X-GM-MSGID"),
            ),
            value(
                MessageDataItemName::GmailThreadId,
                tag_no_case(b"X-GM-THRID"),
            ),
            value(
                MessageDataItemName::GmailLabels,
                tag_no_case(b"X-GM-LABELS"),
            ),
        ))(input)
    }

    pub(super) fn msg_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
        alt((
            map(
                preceded(tag_no_case(b"X-GM-MSGID "), number64),
                MessageDataItem::GmailMessageId,
            ),
            map(
                preceded(tag_no_case(b"X-GM-THRID "), number64),
                MessageDataItem::GmailThreadId,
            ),
            map(
                preceded(
                    tag_no_case(b"X-GM-LABELS "),
                    delimited(char('('), opt(separated_list1(sp, gmail_label)), char(')')),
                ),
                |labels| MessageDataItem::GmailLabels(labels.unwrap_or_default()),
            ),
        ))(input)
    }

    /// `gmail-label = "\" atom / astring`
    fn gmail_label(input: &[u8]) -> IMAPResult<&[u8], GmailLabel> {
        alt((
            map(preceded(char('\\'), atom), GmailLabel::System),
            map(astring, GmailLabel::User),
        ))(input)
    }
}

#[cfg(feature = "ext_preview")]
mod preview {
    use imap_types::fetch::{MessageDataItem, MessageDataItemName};
    use nom::{
        bytes::streaming::tag_no_case,
        combinator::{map, opt},
        sequence::preceded,
    };

    use crate::{core::nstring, decode::IMAPResult};

    pub(super) fn fetch_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItemName> {
        map(
            preceded(tag_no_case(b"PREVIEW"), opt(tag_no_case(b" (LAZY)"))),
            |lazy| MessageDataItemName::Preview {
                lazy: lazy.is_some(),
            },
        )(input)
    }

    pub(super) fn msg_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
        map(
            preceded(tag_no_case(b"PREVIEW "), nstring),
            MessageDataItem::Preview,
        )(input)
    }
}

#[cfg(feature = "ext_objectid")]
mod objectid {
    use imap_types::{
        extensions::objectid::{ObjectId, is_objectid_char},
        fetch::{MessageDataItem, MessageDataItemName},
    };
    use nom::{
        branch::alt,
        bytes::streaming::{tag_no_case, take_while_m_n},
        character::streaming::char,
        combinator::{map, value},
        sequence::{delimited, preceded},
    };

    use crate::{core::nil, decode::IMAPResult};

    pub(super) fn fetch_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItemName> {
        alt((
            value(MessageDataItemName::EmailId, tag_no_case(b"EMAILID")),
            value(MessageDataItemName::ThreadId, tag_no_case(b"THREADID")),
        ))(input)
    }

    pub(super) fn msg_att(input: &[u8]) -> IMAPResult<&[u8], MessageDataItem> {
        alt((
            map(
                preceded(
                    tag_no_case(b"EMAILID "),
                    delimited(char('('), objectid, char(')')),
                ),
                MessageDataItem::EmailId,
            ),
            map(
                preceded(
                    tag_no_case(b"THREADID "),
                    alt((
                        map(delimited(char('('), objectid, char(')')), Some),
                        value(None, nil),
                    )),
                ),
                MessageDataItem::ThreadId,
            ),
        ))(input)
    }

    /// `objectid = 1*255(ALPHA / DIGIT / "_" / "-")`
    fn objectid(input: &[u8]) -> IMAPResult<&[u8], ObjectId> {
        map(
            take_while_m_n(1, 255, is_objectid_char),
            |bytes: &[u8]| {
                // The parser lets through only what `ObjectId` accepts.
                ObjectId::try_from(core::str::from_utf8(bytes).unwrap()).unwrap()
            },
        )(input)
    }
}

#[cfg(all(
    test,
    any(
        feature = "ext_gmail",
        feature = "ext_preview",
        feature = "ext_objectid"
    )
))]
mod tests {
    #[cfg(feature = "ext_objectid")]
    use std::format;
    use std::{num::NonZeroU32, vec, vec::Vec};

    use imap_types::{
        command::{Command, CommandBody},
        core::Vec1,
        fetch::{MessageDataItem, MessageDataItemName},
        response::{Data, Response},
    };

    use crate::testing::{kat_inverse_command, kat_inverse_response};

    fn fetch(items: Vec<MessageDataItemName<'static>>) -> Command<'static> {
        Command::new("A1", CommandBody::fetch("1:*", items, true).unwrap()).unwrap()
    }

    fn fetched(items: Vec<MessageDataItem<'static>>) -> Response<'static> {
        Response::Data(Data::Fetch {
            seq: NonZeroU32::new(1).unwrap(),
            items: Vec1::try_from(items).unwrap(),
        })
    }

    #[cfg(feature = "ext_gmail")]
    #[test]
    fn test_kat_inverse_gmail() {
        use imap_types::{
            core::{AString, Atom},
            extensions::gmail::GmailLabel,
        };

        kat_inverse_command(&[(
            b"A1 UID FETCH 1:* (X-GM-MSGID X-GM-THRID X-GM-LABELS UID)\r\n".as_ref(),
            b"".as_ref(),
            fetch(vec![
                MessageDataItemName::GmailMessageId,
                MessageDataItemName::GmailThreadId,
                MessageDataItemName::GmailLabels,
                MessageDataItemName::Uid,
            ]),
        )]);

        kat_inverse_response(&[
            (
                b"* 1 FETCH (X-GM-THRID 1278455344230334865 X-GM-MSGID 18446744073709551615 X-GM-LABELS (\\Inbox \\Sent Important \"Muy Importante\") UID 5)\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![
                    MessageDataItem::GmailThreadId(1278455344230334865),
                    MessageDataItem::GmailMessageId(u64::MAX),
                    MessageDataItem::GmailLabels(vec![
                        GmailLabel::System(Atom::try_from("Inbox").unwrap()),
                        GmailLabel::System(Atom::try_from("Sent").unwrap()),
                        GmailLabel::User(AString::try_from("Important").unwrap()),
                        GmailLabel::User(AString::try_from("Muy Importante").unwrap()),
                    ]),
                    MessageDataItem::Uid(NonZeroU32::new(5).unwrap()),
                ]),
            ),
            (
                b"* 1 FETCH (X-GM-LABELS ())\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![MessageDataItem::GmailLabels(vec![])]),
            ),
        ]);
    }

    /// A label may come as a literal, as a name with a non-ASCII character does.
    #[cfg(feature = "ext_gmail")]
    #[test]
    fn test_gmail_label_literal() {
        use imap_types::extensions::gmail::GmailLabel;

        use crate::{ResponseCodec, decode::Decoder};

        let (rest, got) = ResponseCodec::default()
            .decode(b"* 1 FETCH (X-GM-LABELS ({5}\r\na\"b c &AOk-))\r\n")
            .unwrap();
        assert!(rest.is_empty());
        let Response::Data(Data::Fetch { items, .. }) = got else {
            panic!("not a fetch")
        };
        let MessageDataItem::GmailLabels(labels) = items.into_iter().next().unwrap() else {
            panic!("not labels")
        };
        assert_eq!(labels.len(), 2);
        assert!(matches!(labels[0], GmailLabel::User(_)));
    }

    #[cfg(feature = "ext_preview")]
    #[test]
    fn test_kat_inverse_preview() {
        use imap_types::core::NString;

        kat_inverse_command(&[
            (
                b"A1 UID FETCH 1:* (PREVIEW)\r\n".as_ref(),
                b"".as_ref(),
                fetch(vec![MessageDataItemName::Preview { lazy: false }]),
            ),
            (
                b"A1 UID FETCH 1:* (PREVIEW (LAZY) UID)\r\n".as_ref(),
                b"".as_ref(),
                fetch(vec![
                    MessageDataItemName::Preview { lazy: true },
                    MessageDataItemName::Uid,
                ]),
            ),
        ]);

        kat_inverse_response(&[
            (
                b"* 1 FETCH (PREVIEW \"Lorem ipsum dolor sit amet\")\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![MessageDataItem::Preview(
                    NString::try_from("Lorem ipsum dolor sit amet").unwrap(),
                )]),
            ),
            (
                b"* 1 FETCH (PREVIEW NIL)\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![MessageDataItem::Preview(NString(None))]),
            ),
        ]);
    }

    #[cfg(feature = "ext_objectid")]
    #[test]
    fn test_kat_inverse_objectid() {
        use imap_types::extensions::objectid::ObjectId;

        kat_inverse_command(&[(
            b"A1 UID FETCH 1:* (EMAILID THREADID)\r\n".as_ref(),
            b"".as_ref(),
            fetch(vec![
                MessageDataItemName::EmailId,
                MessageDataItemName::ThreadId,
            ]),
        )]);

        kat_inverse_response(&[
            (
                b"* 1 FETCH (EMAILID (M6d99ac3275bb4e) THREADID (T64b478a75b7ea9))\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![
                    MessageDataItem::EmailId(ObjectId::try_from("M6d99ac3275bb4e").unwrap()),
                    MessageDataItem::ThreadId(Some(ObjectId::try_from("T64b478a75b7ea9").unwrap())),
                ]),
            ),
            (
                b"* 1 FETCH (THREADID NIL)\r\n".as_ref(),
                b"".as_ref(),
                fetched(vec![MessageDataItem::ThreadId(None)]),
            ),
        ]);
    }

    /// An object identifier is at most 255 characters long.
    #[cfg(feature = "ext_objectid")]
    #[test]
    fn test_objectid_too_long() {
        use crate::{ResponseCodec, decode::Decoder};

        let line = |length: usize| format!("* 1 FETCH (EMAILID ({}))\r\n", "a".repeat(length));

        assert!(
            ResponseCodec::default()
                .decode(line(255).as_bytes())
                .is_ok()
        );
        assert!(
            ResponseCodec::default()
                .decode(line(256).as_bytes())
                .is_err()
        );
    }
}
