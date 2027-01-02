//! Parameters of protocol version 1 (Section 9) and registered or placeholder values
//! (Section 10).

use crate::time::Duration;

// --- Section 10: registered and unregistered values -------------------------------------------

/// 16-bit service UUID of Profile S. PLACEHOLDER: the Bluetooth SIG has not assigned the value
/// (Section 10, TBD). `0xFFFF` is the value of the Appendix B example. Do not ship.
pub const PROFILE_S_UUID16_TBD: u16 = 0xFFFF;
/// True while [`PROFILE_S_UUID16_TBD`] is a placeholder. Profile S MUST NOT be used on air.
pub const PROFILE_S_UUID16_IS_PLACEHOLDER: bool = true;
/// 128-bit service UUID of Profile L, `c616955a-b6d2-418a-b730-52c9e8818982`, big-endian.
pub const PROFILE_L_UUID128: [u8; 16] = [
    0xc6, 0x16, 0x95, 0x5a, 0xb6, 0xd2, 0x41, 0x8a, 0xb7, 0x30, 0x52, 0xc9, 0xe8, 0x81, 0x89, 0x82,
];
/// Characteristic "Courier Transfer", `6618bec3-cc2b-4b70-a36a-a9809677fdec`, big-endian.
pub const TRANSFER_CHAR_UUID128: [u8; 16] = [
    0x66, 0x18, 0xbe, 0xc3, 0xcc, 0x2b, 0x4b, 0x70, 0xa3, 0x6a, 0xa9, 0x80, 0x96, 0x77, 0xfd, 0xec,
];
/// EDHOC exporter label TBD1. PLACEHOLDER from the private use range until IANA assigns a value
/// (Sections 8.4, 10).
pub const EDHOC_EXPORTER_LABEL_TBD1: u32 = 32768;
/// Well-known URI suffix. PLACEHOLDER: not registered (Section 10).
pub const WELL_KNOWN_PATH_TBD: &str = "/.well-known/courier";
pub const WELL_KNOWN_SYNC_PATH_TBD: &str = "/.well-known/courier/sync";
pub const WELL_KNOWN_WAIT_PATH_TBD: &str = "/.well-known/courier/wait";
pub const WELL_KNOWN_BLOB_PREFIX_TBD: &str = "/.well-known/courier/blob/";
/// Uri-Path segments of the control resource inside OSCORE (Section 5.6).
pub const CTL_URI_PATH: [&str; 2] = [".well-known", "courier"];
/// Uri-Path segments of the EDHOC resource (Section 8.2).
pub const EDHOC_URI_PATH: [&str; 2] = [".well-known", "edhoc"];
/// Uri-Path segments of the firmware resource (Appendix A).
pub const FW_URI_PATH: [&str; 3] = [".well-known", "courier", "fw"];

// --- Sections 3, 4 --------------------------------------------------------------------------

pub const SERVER_NAME_MIN: usize = 4;
pub const SERVER_NAME_MAX: usize = 100;
pub const BINDINGS_MAX: usize = 4;
pub const BINDINGS_MIN_SUPPORTED: usize = 2;
pub const EID_ROTATION: Duration = Duration::from_secs(900);
/// The device stores a reserved counter at least every 16 increments (Section 3.3).
pub const EID_COUNTER_RESERVE: u32 = 16;
pub const EID_WINDOW_LOW_MARGIN: u32 = 96;
pub const EID_WINDOW_HIGH_MARGIN: u32 = 32;
pub const EID_WINDOW_MAX: u32 = 4096;
pub const EID_SEARCH_AHEAD: u32 = 4096;
pub const CONTROL_IDLE_INTERVAL: Duration = Duration::from_hours(24);
pub const CONTROL_IDLE_INTERVAL_MAX: Duration = Duration::from_hours(7 * 24);

pub const INFO_ENTRIES_MAX: usize = 8;
pub const ENTRY_INFO: u8 = 254;
pub const ENTRY_CLAIM: u8 = 255;
pub const ATT_MTU_MIN: u16 = 23;
pub const ATT_MTU_BLOB_MIN: u16 = 185;
pub const FRAME_MAX: usize = 512;
pub const MSG_MAX: usize = 1152;
pub const MSG_MIN: usize = 4;
pub const DEVICE_MSG_LIMIT_MIN: usize = 512;
pub const UNACKED_MAX: usize = 8;
pub const WAIT_SECONDS_MAX: u8 = 10;
pub const WAIT_FRAMES_MAX: u8 = 2;

pub const ADV_INTERVAL_IDLE_US: u32 = 1_285_000;
pub const ADV_INTERVAL_IDLE_MIN_US: u32 = 100_000;
pub const ADV_INTERVAL_IDLE_MAX_US: u32 = 10_240_000;
pub const ADV_INTERVAL_READY_FAST_US: u32 = 152_500;
pub const ADV_INTERVAL_READY_MID_US: u32 = 417_500;
pub const ADV_INTERVAL_READY_SLOW_US: u32 = 1_022_500;
pub const ADV_READY_FAST_FOR: Duration = Duration::from_secs(60);
pub const ADV_READY_MID_UNTIL: Duration = Duration::from_mins(10);

pub const SESSION_CCCD_TIMEOUT: Duration = Duration::from_secs(3);
pub const SESSION_INACTIVITY: Duration = Duration::from_secs(5);
pub const SESSION_MAX: Duration = Duration::from_secs(30);
pub const SESSION_MAX_BLOB: Duration = Duration::from_secs(120);
pub const SESSION_BLOB_STATUS_EXTENSION: Duration = Duration::from_secs(10);
pub const GATEWAY_DISCONNECT_AFTER_END: Duration = Duration::from_secs(2);
pub const REOFFER_HANDED_OFF_MAX: usize = 8;
pub const REOFFER_HANDED_OFF_MIN_AGE: Duration = Duration::from_secs(60);
pub const REOFFER_BASE: Duration = Duration::from_secs(60);
pub const REOFFER_MAX: Duration = Duration::from_hours(1);
pub const UPLINK_LIFETIME: Duration = Duration::from_hours(72);

pub const CONN_BUDGET_MAX: u8 = 12;
pub const CONN_BUDGET_REFILL: Duration = Duration::from_mins(5);
pub const CONN_BUDGET_IDLE_FLOOR: u8 = 6;
pub const HOLD_DOWN: Duration = Duration::from_secs(60);
pub const UNKNOWN_HINTS_PER_HOUR: u32 = 10;
pub const UNKNOWN_HINT_CONNECTS_PER_HOUR: u32 = 3;
/// Sessions per hour after a wake advertisement that gave the gateway no uplink.
pub const WAKE_USELESS_PER_HOUR: u32 = 6;

// --- Section 5 ------------------------------------------------------------------------------

pub const RESPONSE_CACHE_RETENTION: Duration = Duration::from_hours(96);
pub const DEVICE_RESPONSE_CACHE_SLOTS: usize = 4;
pub const DOWNLINK_REQUESTS_OPEN_MAX: u32 = 4;
pub const ECHO_LIFETIME_DEFAULT: Duration = Duration::from_hours(24);
pub const ECHO_LIFETIME_ACTION: Duration = Duration::from_secs(30);
pub const DEVICE_TOKEN_MIN: usize = 2;
pub const SERVER_TOKEN_LEN: usize = 8;

// --- Section 6 ------------------------------------------------------------------------------

pub const CONSENT_VALIDITY_DEFAULT_S: u32 = 86_400;
pub const CONSENT_VALIDITY_MIN_S: u32 = 300;
pub const CONSENT_VALIDITY_MAX_S: u32 = 604_800;
pub const CONSENT_FAILURE_FIRST: Duration = Duration::from_mins(5);
pub const CONSENT_FAILURE_MAX: Duration = Duration::from_hours(24);
pub const CONSENT_NEW_FAILED_PER_HOUR: u32 = 10;
pub const CONSENT_NEW_TOTAL_PER_HOUR: u32 = 30;
pub const CONSENT_NEW_PER_DOMAIN_PER_HOUR: u32 = 2;
pub const NAMES_PER_HINT: usize = 4;
pub const SYNC_UPLINK_COLLECT: Duration = Duration::from_millis(100);
pub const SYNC_SIGHTING_COLLECT: Duration = Duration::from_secs(2);
pub const SIGHTING_INTERVAL_DEFAULT_S: u32 = 900;
/// Longest time between the measurement of a position and the last reception of an EID.
pub const LOCATION_MAX_AGE: Duration = Duration::from_secs(30);
pub const SYNC_AFTER_STATUS2: Duration = Duration::from_secs(2);
pub const SYNC_AFTER_STATUS2_MAX: u8 = 2;
pub const DOWNLINK_SENDS_PER_EID: u8 = 3;
pub const SYNC_BODY_MIN_ACCEPTED: usize = 65_536;
pub const SYNC_DOWNLINK_BUDGET_DEFAULT: u32 = 16_384;
pub const CARRY_TIME_MAX_S: u32 = 86_400;
pub const SERVER_SYNC_ANSWER_TARGET: Duration = Duration::from_secs(2);
pub const SYNC_RETRY_FIRST: Duration = Duration::from_secs(60);
pub const SYNC_RETRY_MAX: Duration = Duration::from_hours(1);
pub const GATEWAY_UPLINK_TTL: Duration = Duration::from_hours(24);
pub const GATEWAY_UPLINKS_PER_EID: usize = 8;
pub const GATEWAY_UPLINKS_PER_SESSION: usize = 16;
pub const DOWNLINK_TTL_MAX_S: u32 = 86_400;
pub const CACHE_SHARE_PER_NAME_PERCENT: u32 = 25;
pub const CACHE_SHARE_UNCHECKED_PERCENT: u32 = 10;
pub const TAGS_PER_DOWNLINK_MAX: usize = 98;
pub const OFFLINE_COPIES_PER_MESSAGE: u32 = 8;
pub const OFFLINE_COPIES_WINDOW: Duration = Duration::from_hours(6);
pub const OFFLINE_COPIES_PER_PREFIX: u32 = 2;

// Section 6.8
/// The server ends a wait without a message after this time.
pub const WAIT_TIME: Duration = Duration::from_secs(50);
/// A gateway names an EID in a wait that it received at most this time ago, and connects to its
/// device at once.
pub const WAIT_HEARD: Duration = Duration::from_secs(60);
/// Least time between the starts of two waits of one gateway to one server.
pub const WAIT_SPACING: Duration = Duration::from_secs(2);
/// Time after which a request that one wait got goes to all other waits.
pub const WAIT_NEXT: Duration = Duration::from_secs(5);
pub const WAIT_NEAR_MAX: usize = 1000;
/// Messages that a gateway names as held, per EID.
pub const WAIT_HELD_MAX: usize = 16;
pub const WAIT_RETRY_FIRST: Duration = Duration::from_secs(10);
pub const WAIT_RETRY_MAX: Duration = Duration::from_hours(1);

// --- Section 7 ------------------------------------------------------------------------------

pub const BLOB_MAX: u32 = 1_048_576;
pub const BLOB_BLOCK: u32 = 4096;
pub const BLOB_HASH_LEN: usize = 16;
pub const BLOB_SESSIONS_PER_HOUR: u32 = 4;
pub const BLOB_BAD_UNITS_PER_SESSION: u32 = 2;
pub const BLOB_UNITS_PER_WANT: usize = 32;
pub const BLOB_FETCH_BYTES_PER_HOUR: u32 = 4 * 1_048_576;
pub const BLOB_FAILED_REQUESTS_PER_HOUR: u32 = 4;

// --- Section 8 ------------------------------------------------------------------------------

pub const EDHOC_METHOD: u8 = 3;
pub const EDHOC_SUITE: u8 = 2;
pub const C_R_LEN: usize = 4;
pub const KID_I_LEN: usize = 8;
pub const KID_LEN: usize = 7;
pub const HANDSHAKE_LIFETIME: Duration = Duration::from_hours(72);
pub const HANDSHAKE_REPLACE_AFTER: Duration = Duration::from_hours(24);
pub const HANDSHAKE_REPLACE_OFFERS: u32 = 3;
pub const BAD_MESSAGE_2_PER_SESSION: u32 = 2;
pub const SERVER_PENDING_SESSION: Duration = Duration::from_hours(96);
pub const SERVER_PENDING_PER_PREFIX: usize = 1000;
pub const FAILED_COMBINED_PER_PREFIX_HOUR: u32 = 16;
pub const FAILED_COMBINED_TOTAL: u32 = 1 << 20;
pub const UPLINK_INDEX_WINDOW: u32 = 64;
pub const UPLINK_INDEX_LOOKAHEAD: u32 = 64;
/// Indexes above U + 56 are for handshake and control messages only.
pub const UPLINK_INDEX_APP_LOOKAHEAD: u32 = 56;
pub const INDEX_RESERVE: u32 = 16;
pub const DOWNLINK_INDEX_WINDOW: u32 = 4;
pub const DOWNLINK_INDEX_LOOKAHEAD: u32 = 32;
pub const KEY_UPDATE_INTERVAL: Duration = Duration::from_hours(30 * 24);
pub const PREV_RETENTION: Duration = Duration::from_hours(96);
pub const RECOVERY_SILENCE: Duration = Duration::from_hours(7 * 24);
pub const RECOVERY_ACKED_UPLINKS: u32 = 20;
/// `T_401`: default, and the range in which the maker of a device can set it.
pub const RECOVERY_AFTER_401: Duration = Duration::from_hours(24);
pub const RECOVERY_AFTER_401_MIN: Duration = Duration::from_hours(1);
pub const RECOVERY_AFTER_401_MAX: Duration = Duration::from_hours(24);
pub const RECOVERY_MIN_INTERVAL: Duration = Duration::from_hours(24);
pub const SERVER_CHANGE_TIMEOUT: Duration = Duration::from_hours(14 * 24);
pub const CLAIM_WINDOW: Duration = Duration::from_secs(120);
pub const CLAIM_HANDSHAKES_MAX: u32 = 3;
pub const CLAIM_CODE_LEN: usize = 16;
