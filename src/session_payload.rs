//! The capture sessions as the helper sends them to the application: the
//! `get_sessions` and `get_whitelist_exceptions` answers.
//!
//! An answer is `base64(bincode(Vec<SessionInfo>))`. bincode reads fields by
//! position, so a reader decodes only the `SessionInfo` layout of its own
//! build, and a list of another layout can decode by chance and be misread.
//! A version tag before the body, [`SESSIONS_PAYLOAD_TAG`], names the layout.
//!
//! A helper and an application of two versions run together during every
//! update, so the tag is sent only to a reader that asks for it: the
//! application names the tag it reads in the order's second argument, which
//! a helper before 2.4.3 ignores.
//!
//! | helper | application | answer | read |
//! |---|---|---|---|
//! | 2.4.3 | 2.4.3 | tagged | the tag is checked before any field |
//! | before | 2.4.3 | no tag | as layout 1, that of every helper from 2.0 on |
//! | 2.4.3 | before | no tag | as before |

use base64::{engine::general_purpose, Engine as _};
use flodbadd::sessions::SessionInfo;

/// The version tag of the session list. Change it with every change of the
/// serialized layout of `SessionInfo`
/// (`the_layout_is_the_one_the_tag_names` fails on one). It ends with a
/// character outside the base64 alphabet, so an answer without a tag never
/// starts with it.
pub const SESSIONS_PAYLOAD_TAG: &str = "sessv1:";

/// The layout of the answers sent without a tag, by the helpers from 2.0 to
/// 2.4.2. It never changes.
const UNTAGGED_LAYOUT: &str = "sessv1:";

/// The answer for a reader that asked with `reader` (the order's second
/// argument): with the tag when it named one, without it otherwise. Also
/// returns the length before base64.
pub fn encode_sessions(
    sessions: &[SessionInfo],
    reader: &str,
) -> Result<(String, usize), bincode::error::EncodeError> {
    let bytes = bincode::serde::encode_to_vec(sessions, bincode::config::standard())?;
    let mut answer = String::with_capacity(SESSIONS_PAYLOAD_TAG.len() + bytes.len() / 3 * 4 + 4);
    if !reader.is_empty() {
        answer.push_str(SESSIONS_PAYLOAD_TAG);
    }
    general_purpose::STANDARD.encode_string(&bytes, &mut answer);
    Ok((answer, bytes.len()))
}

/// The sessions of an answer, or why it cannot be read: a tag this build does
/// not read, an answer without a tag once this build's layout is no longer
/// the untagged one, a body that does not decode, or bytes left after the
/// list. Names the tag that came, never the content.
pub fn decode_sessions(answer: &str) -> Result<Vec<SessionInfo>, String> {
    decode_as(answer, SESSIONS_PAYLOAD_TAG)
}

fn decode_as(answer: &str, reads: &str) -> Result<Vec<SessionInfo>, String> {
    let (sent, body) = match answer.split_once(':') {
        Some((version, body)) if version.len() < 32 => (format!("{version}:"), body),
        Some(_) => return Err("the session list is not base64".to_string()),
        None => (UNTAGGED_LAYOUT.to_string(), answer),
    };
    if sent != reads {
        return Err(format!(
            "the helper and the application are different versions: the session list came as {sent:?}, this version reads {reads:?}"
        ));
    }
    let bytes = general_purpose::STANDARD
        .decode(body)
        .map_err(|e| format!("the session list is not base64: {e}"))?;
    let (sessions, used): (Vec<SessionInfo>, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
            .map_err(|e| format!("the session list does not decode: {e}"))?;
    if used != bytes.len() {
        return Err(format!(
            "the session list has {} bytes left after its last session",
            bytes.len() - used
        ));
    }
    Ok(sessions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, TimeZone, Utc};
    use flodbadd::asn_db::Record;
    use flodbadd::sessions::{
        DomainResolutionType, NameConfirmation, Protocol, Session, SessionL7,
        SessionProcessDiskUsage, SessionStats, SessionStatus, WhitelistState,
    };
    use sha2::{Digest, Sha256};

    fn at(second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, second).unwrap()
    }

    /// A session with a value in every field, each different from its
    /// neighbours. Written out in full: a new field does not compile here
    /// until somebody has read the tag's rule.
    fn full_session() -> SessionInfo {
        SessionInfo {
            session: Session {
                protocol: Protocol::UDP,
                src_ip: "192.0.2.10".parse().unwrap(),
                src_port: 50_001,
                dst_ip: "2001:db8::7".parse().unwrap(),
                dst_port: 443,
            },
            status: SessionStatus {
                active: true,
                added: false,
                activated: true,
                deactivated: false,
            },
            stats: SessionStats {
                start_time: at(1),
                end_time: Some(at(2)),
                last_activity: at(3),
                inbound_bytes: 301,
                outbound_bytes: 302,
                orig_pkts: 303,
                resp_pkts: 304,
                orig_ip_bytes: 305,
                resp_ip_bytes: 306,
                history: "ShADad".into(),
                conn_state: Some("SF".into()),
                missed_bytes: 307,
                average_packet_size: 1.5,
                inbound_outbound_ratio: 2.5,
                segment_count: 308,
                current_segment_start: at(4),
                last_segment_end: Some(at(5)),
                segment_interarrival: 3.5,
                total_segment_interarrival: 4.5,
                in_segment: true,
                segment_timeout: 5.5,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: true,
            is_self_dst: false,
            src_domain: Some("host.example".into()),
            dst_domain: Some("service.example".into()),
            src_domain_type: DomainResolutionType::Reverse,
            dst_domain_type: DomainResolutionType::SNI,
            // Not serialized: a decoded session reads it unmeasured.
            dst_name_confirmation: NameConfirmation::Unmeasured,
            dst_service: Some("https".into()),
            l7: Some(SessionL7 {
                pid: 401,
                process_name: "tool".into(),
                process_path: "/usr/bin/tool".into(),
                username: "alice".into(),
                cmd: vec!["tool".into(), "--run".into()],
                cwd: Some("/home/alice".into()),
                memory: 402,
                start_time: 403,
                run_time: 404,
                cpu_usage: 405,
                accumulated_cpu_time: 406,
                disk_usage: SessionProcessDiskUsage {
                    total_written_bytes: 407,
                    written_bytes: 408,
                    total_read_bytes: 409,
                    read_bytes: 410,
                },
                open_files: vec!["/home/alice/a".into()],
                parent_pid: Some(411),
                parent_process_name: "sh".into(),
                parent_process_path: "/bin/sh".into(),
                parent_cmd: vec!["sh".into(), "run.sh".into()],
                parent_script_path: Some("run.sh".into()),
                grandparent_pid: Some(412),
                grandparent_process_name: "init".into(),
                grandparent_process_path: "/sbin/init".into(),
                grandparent_cmd: vec!["init".into()],
                grandparent_script_path: Some("start.sh".into()),
                spawned_from_tmp: true,
            }),
            src_asn: Some(Record {
                as_number: 64_496,
                country: "ZZ".into(),
                owner: "SOURCE-EXAMPLE".into(),
            }),
            dst_asn: Some(Record {
                as_number: 64_497,
                country: "ZX".into(),
                owner: "DESTINATION-EXAMPLE".into(),
            }),
            is_whitelisted: WhitelistState::NonConforming,
            criticality: "blacklist:example".into(),
            dismissed: true,
            whitelist_reason: Some("no rule".into()),
            uid: "uid-1".into(),
            last_modified: at(6),
        }
    }

    /// The answer of a helper before the tag, as it wrote it.
    fn answer_before_the_tag(sessions: &[SessionInfo]) -> String {
        let bytes = bincode::serde::encode_to_vec(sessions, bincode::config::standard()).unwrap();
        general_purpose::STANDARD.encode(bytes)
    }

    /// An application before the tag, as it read an answer.
    fn read_before_the_tag(answer: &str) -> Result<Vec<SessionInfo>, String> {
        let bytes = general_purpose::STANDARD
            .decode(answer)
            .map_err(|e| e.to_string())?;
        let (sessions, _): (Vec<SessionInfo>, _) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                .map_err(|e| e.to_string())?;
        Ok(sessions)
    }

    #[test]
    fn a_reader_that_names_the_tag_gets_it_and_reads_every_field() {
        let sessions = vec![full_session(), full_session()];
        let (answer, len) = encode_sessions(&sessions, SESSIONS_PAYLOAD_TAG).unwrap();
        assert!(answer.starts_with(SESSIONS_PAYLOAD_TAG));
        assert!(len > 0);
        assert_eq!(decode_sessions(&answer).unwrap(), sessions);
        let (none, _) = encode_sessions(&[], SESSIONS_PAYLOAD_TAG).unwrap();
        assert_eq!(decode_sessions(&none).unwrap(), Vec::<SessionInfo>::new());
    }

    #[test]
    fn a_helper_before_the_tag_is_read() {
        let sessions = vec![full_session()];
        let answer = answer_before_the_tag(&sessions);
        assert_eq!(decode_sessions(&answer).unwrap(), sessions);
        let none = answer_before_the_tag(&[]);
        assert_eq!(decode_sessions(&none).unwrap(), Vec::<SessionInfo>::new());
    }

    /// Such an application sends an empty second argument.
    #[test]
    fn an_application_before_the_tag_reads_this_helper() {
        let sessions = vec![full_session()];
        let (answer, _) = encode_sessions(&sessions, "").unwrap();
        assert_eq!(answer, answer_before_the_tag(&sessions));
        assert_eq!(read_before_the_tag(&answer).unwrap(), sessions);
    }

    /// The case the tag is for: another layout is refused by name, in either
    /// direction, before a field is read.
    #[test]
    fn another_layout_is_refused_by_name() {
        let (answer, _) = encode_sessions(&[full_session()], SESSIONS_PAYLOAD_TAG).unwrap();
        let body = answer.strip_prefix(SESSIONS_PAYLOAD_TAG).unwrap();
        let error = decode_sessions(&format!("sessv2:{body}")).unwrap_err();
        assert!(error.contains("sessv2:"), "{error}");
        assert!(error.contains("different versions"), "{error}");

        // A later build whose layout is no longer the untagged one refuses
        // an answer without a tag instead of misreading it.
        let error = decode_as(body, "sessv2:").unwrap_err();
        assert!(error.contains("different versions"), "{error}");
        assert!(decode_as(&answer, "sessv2:").is_err());
    }

    #[test]
    fn a_damaged_list_is_refused_whole() {
        let mut bytes =
            bincode::serde::encode_to_vec(vec![full_session()], bincode::config::standard())
                .unwrap();
        bytes.push(0);
        let longer = general_purpose::STANDARD.encode(&bytes);
        assert!(decode_sessions(&longer)
            .unwrap_err()
            .contains("1 bytes left"));
        bytes.truncate(bytes.len() - 5);
        let shorter = general_purpose::STANDARD.encode(&bytes);
        assert!(decode_sessions(&shorter).is_err());
        assert!(decode_sessions("not base64 !").is_err());
        let error = decode_sessions(&format!("{}:", "alice".repeat(20))).unwrap_err();
        assert!(!error.contains("alice"), "{error}");
    }

    /// The bytes of a session with every field set. When this fails, the
    /// serialized layout changed: change `SESSIONS_PAYLOAD_TAG` (never
    /// `UNTAGGED_LAYOUT`) and then the value here, and say in the module's
    /// table what an older helper or application gets.
    #[test]
    fn the_layout_is_the_one_the_tag_names() {
        let bytes =
            bincode::serde::encode_to_vec(full_session(), bincode::config::standard()).unwrap();
        assert_eq!(
            (SESSIONS_PAYLOAD_TAG, hex::encode(Sha256::digest(&bytes))),
            (
                "sessv1:",
                "db57d3566e56ce327fb0d0ac34ff0613623e358d6490927a67193f4c8dc0f2c9".to_string()
            )
        );
    }

    #[test]
    fn the_tag_ends_outside_the_base64_alphabet() {
        let last = SESSIONS_PAYLOAD_TAG.chars().last().unwrap();
        assert_eq!(last, ':');
        assert_eq!(SESSIONS_PAYLOAD_TAG.matches(':').count(), 1);
    }
}
