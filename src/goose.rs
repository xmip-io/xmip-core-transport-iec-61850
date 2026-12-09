//! GOOSE, IEC 61850-8-1 clause 18: the generic object oriented substation
//! event, one publisher's state multicast on raw Ethernet to every
//! subscriber on the bay, repeated with a rising sequence number until the
//! state changes and the state number rises instead.
//!
//! The frame is `EtherType` `0x88b8`, an application identifier, a length,
//! two reserved words, and the goosePDU — `[APPLICATION 1]` — whose eleven
//! context-tagged fields name the control block, the data set, the time,
//! the two numbers, and then `allData`: here, octet strings.

use asn1::context;
use ethernet::{Frame, Mac};
use transport::error::{Result, protocol_error};

/// The `EtherType` of every GOOSE frame.
pub const ETHERTYPE: u16 = 0x88b8;

/// The first of the multicast addresses IEC 61850-8-1 reserves for GOOSE.
pub const MULTICAST: Mac = Mac([0x01, 0x0c, 0xcd, 0x01, 0x00, 0x00]);

const GOOSE_PDU: u8 = 0x61;
const OCTET_STRING_DATA: u8 = context(9, false);

/// The application identifier, the length and the two reserved words.
const HEADER: usize = 8;

/// One GOOSE message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Goose {
    pub app_id: u16,
    pub gocb_ref: String,
    pub time_allowed_to_live: u32,
    pub dat_set: String,
    pub go_id: String,
    /// The UTC time as the eight bytes IEC 61850 lays them out.
    pub time: [u8; 8],
    pub st_num: u32,
    pub sq_num: u32,
    pub simulation: bool,
    pub conf_rev: u32,
    pub nds_com: bool,
    /// The data set's entries, every one an octet string.
    pub data: Vec<Vec<u8>>,
}

impl Goose {
    /// The frame's payload: application identifier, length, reserved words,
    /// the PDU.
    ///
    /// # Errors
    /// A message over the 65 535 bytes its length field counts, its header
    /// included, or of more entries than an `INTEGER` counts.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let all_data: Vec<u8> = self
            .data
            .iter()
            .flat_map(|entry| asn1::tlv(OCTET_STRING_DATA, entry))
            .collect();
        #[expect(
            clippy::map_err_ignore,
            reason = "a TryFromIntError says only that the count did not fit, which the \
                      message says"
        )]
        let entries = i64::try_from(self.data.len())
            .map_err(|_| protocol_error("a data set of more entries than an INTEGER counts"))?;
        let fields = [
            asn1::tlv(context(0, false), self.gocb_ref.as_bytes()),
            asn1::tlv(
                context(1, false),
                &asn1::integer(i64::from(self.time_allowed_to_live)),
            ),
            asn1::tlv(context(2, false), self.dat_set.as_bytes()),
            asn1::tlv(context(3, false), self.go_id.as_bytes()),
            asn1::tlv(context(4, false), &self.time),
            asn1::tlv(context(5, false), &asn1::integer(i64::from(self.st_num))),
            asn1::tlv(context(6, false), &asn1::integer(i64::from(self.sq_num))),
            asn1::tlv(context(7, false), &boolean(self.simulation)),
            asn1::tlv(context(8, false), &asn1::integer(i64::from(self.conf_rev))),
            asn1::tlv(context(9, false), &boolean(self.nds_com)),
            asn1::tlv(context(10, false), &asn1::integer(entries)),
            asn1::tlv(context(11, true), &all_data),
        ]
        .concat();
        let pdu = asn1::tlv(GOOSE_PDU, &fields);
        let length = pdu
            .len()
            .checked_add(HEADER)
            .and_then(|length| u16::try_from(length).ok())
            .ok_or_else(|| {
                protocol_error("a GOOSE message over the 65535 bytes its length counts")
            })?;
        let [a0, a1] = self.app_id.to_be_bytes();
        let [l0, l1] = length.to_be_bytes();
        Ok([[a0, a1, l0, l1, 0, 0, 0, 0].as_slice(), &pdu].concat())
    }

    /// The message `payload` carries.
    ///
    /// # Errors
    /// Shorter than its header, a length that is not the payload's, a PDU
    /// that is not a goosePDU, a field missing, or data that is not octet
    /// strings.
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let Some((&[a0, a1, l0, l1, _, _, _, _], pdu)) = payload.split_first_chunk::<HEADER>()
        else {
            return Err(protocol_error("shorter than a GOOSE header"));
        };
        let length = usize::from(u16::from_be_bytes([l0, l1]));
        if length != payload.len() {
            return Err(protocol_error("a GOOSE length that is not the payload's"));
        }
        let (tag, fields, _) = asn1::ber::read(pdu)?;
        if tag != GOOSE_PDU {
            return Err(protocol_error("a PDU that is not a goosePDU"));
        }
        let fields = asn1::ber::read_all(fields)?;
        let field = |n: u8| asn1::find(&fields, context(n, false));
        #[expect(
            clippy::map_err_ignore,
            reason = "a TryFromIntError says only that the number did not fit, which the \
                      message says"
        )]
        let number = |n: u8| -> Result<u32> {
            u32::try_from(asn1::read_integer(field(n)?)?)
                .map_err(|_| protocol_error("a GOOSE number outside thirty-two bits"))
        };
        let string =
            |n: u8| -> Result<String> { Ok(String::from_utf8_lossy(field(n)?).into_owned()) };
        let flag = |n: u8| -> Result<bool> { Ok(field(n)?.first().is_some_and(|&b| b != 0)) };
        let mut time = [0u8; 8];
        let stamp = field(4)?;
        if stamp.len() != 8 {
            return Err(protocol_error("a time that is not eight bytes"));
        }
        time.copy_from_slice(stamp);
        let entries = asn1::ber::read_all(asn1::find(&fields, context(11, true))?)?;
        let mut data = Vec::with_capacity(entries.len());
        for (tag, entry) in entries {
            if tag != OCTET_STRING_DATA {
                return Err(protocol_error(
                    "a data set entry that is not an octet string",
                ));
            }
            data.push(entry.to_vec());
        }
        if u32::try_from(data.len()).ok() != Some(number(10)?) {
            return Err(protocol_error("numDatSetEntries that is not the entries"));
        }
        Ok(Self {
            app_id: u16::from_be_bytes([a0, a1]),
            gocb_ref: string(0)?,
            time_allowed_to_live: number(1)?,
            dat_set: string(2)?,
            go_id: string(3)?,
            time,
            st_num: number(5)?,
            sq_num: number(6)?,
            simulation: flag(7)?,
            conf_rev: number(8)?,
            nds_com: flag(9)?,
            data,
        })
    }

    /// The message as a frame from `source` to the GOOSE multicast.
    ///
    /// # Errors
    /// A message over what one frame carries.
    pub fn frame(&self, source: Mac) -> Result<Frame> {
        Frame::new(MULTICAST, source, ETHERTYPE, &self.encode()?)
    }

    /// The message a frame carries, or `None` where the frame is not GOOSE.
    ///
    /// # Errors
    /// As [`Goose::decode`].
    #[cfg(test)]
    fn from_frame(frame: &Frame) -> Result<Option<Self>> {
        if frame.ethertype != ETHERTYPE {
            return Ok(None);
        }
        Self::decode(&frame.payload).map(Some)
    }
}

/// A flag as GOOSE carries it: one byte, all ones where true.
const fn boolean(flag: bool) -> [u8; 1] {
    if flag { [0xff] } else { [0] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethernet::Link;
    use std::assert_matches;
    use std::sync::Arc;

    fn sample() -> Goose {
        Goose {
            app_id: 0x0001,
            gocb_ref: "IED1CFG/LLN0$GO$gcb01".into(),
            time_allowed_to_live: 2000,
            dat_set: "IED1CFG/LLN0$DS1".into(),
            go_id: "IED1_gcb01".into(),
            time: [0x5f, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x0a],
            st_num: 3,
            sq_num: 17,
            simulation: false,
            conf_rev: 1,
            nds_com: false,
            data: vec![b"trip".to_vec(), vec![0xff; 40]],
        }
    }

    #[test]
    fn a_goose_frame_goes_over_the_ethernet_loopback_and_back() {
        let link: Arc<dyn Link> = Arc::new(ethernet::Loopback::new());
        let goose = sample();
        let frame = goose.frame(Mac([2, 0, 0, 0, 0, 1])).expect("frame");
        assert_eq!(frame.destination, MULTICAST);
        assert_eq!(frame.ethertype, ETHERTYPE);
        assert_eq!(
            &frame.payload[..4],
            &[0, 1, 0, u8::try_from(frame.payload.len()).expect("short")]
        );
        assert_eq!(frame.payload[8], 0x61, "goosePDU");
        link.transmit(&frame).expect("transmit");
        let back = link
            .receive(std::time::Duration::ZERO)
            .expect("receive")
            .expect("frame");
        assert_eq!(Goose::from_frame(&back).expect("goose"), Some(goose));
        let ip = Frame::new(MULTICAST, Mac([2; 6]), 0x0800, &[0x45]).expect("ip");
        assert_eq!(Goose::from_frame(&ip).expect("not goose"), None);
    }

    #[test]
    fn what_is_not_goose_is_refused() {
        assert_matches!(Goose::decode(&[0, 1, 0]), Err(_), "short");
        let mut wire = sample().encode().expect("encode");
        wire[3] ^= 1;
        assert_matches!(Goose::decode(&wire), Err(_), "length");
        let mut wire = sample().encode().expect("encode");
        wire[8] = 0x30;
        assert_matches!(Goose::decode(&wire), Err(_), "not a goosePDU");
        let mut no_count = sample();
        no_count.data.clear();
        let mut wire = no_count.encode().expect("encode");
        let at = wire.len() - 4;
        wire[at] = 0x89;
        assert_matches!(Goose::decode(&wire), Err(_), "a stray entry");
        let mut goose = sample();
        goose.simulation = true;
        goose.nds_com = true;
        let wire = goose.encode().expect("encode");
        assert!(wire.windows(3).any(|w| w == [context(7, false), 1, 0xff]));
        assert_eq!(Goose::decode(&wire).expect("flags"), goose);
        assert_eq!(asn1::BOOLEAN, 0x01, "the tag a bare BOOLEAN would carry");
        // Until 2026-12-09 a message over 65 535 bytes said 65 535.
        let mut over = sample();
        over.data = vec![vec![0; 65_536]];
        assert_matches!(over.encode(), Err(_), "over its length");
    }
}
