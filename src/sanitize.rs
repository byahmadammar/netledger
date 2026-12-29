//! Centralized display sanitization and safe UTF-8 / IPv6 formatting utilities.
//!
//! Strips terminal escape injections (7-bit & 8-bit ANSI CSI, OSC including OSC 52 clipboard
//! hijack, OSC 8 hyperlinks, and OSC 0/2 title spoofing, DCS/SOS/PM/APC, and 2-byte/nF escapes),
//! Unicode `BiDi` Trojan-Source overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`,
//! `U+061C`), `\r`, and C0/C1/DEL/NUL control characters across TUI rendering, CLI output, and
//! CSV/JSON/NDJSON exports while leaving persisted SQLite / baseline keys untouched.

use std::iter::Peekable;
use std::net::{IpAddr, SocketAddr};
use std::str::Chars;

/// Returns `true` if `ch` is a Unicode Bidirectional (`BiDi`) override, isolate, embedding, or
/// directional mark used in Trojan-Source visual spoofing attacks.
#[inline]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' // Arabic Letter Mark (ALM)
        | '\u{200E}'..='\u{200F}' // LRM, RLM
        | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
        | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
    )
}

/// Sanitizes untrusted text for safe display in TUI cells, CLI tables, and exported reports.
///
/// - Strips 7-bit `ESC` (`\x1B`) ANSI CSI, OSC (OSC 52, OSC 8, OSC 0/2), DCS/SOS/PM/APC, nF,
///   and 2-byte escape sequences in `O(1)` stack space.
/// - Strips 8-bit C1 escape sequences (`U+009B` CSI, `U+009D` OSC, `U+0090` DCS, `U+0098` SOS,
///   `U+009E` PM, `U+009F` APC).
/// - Strips Unicode `BiDi` Trojan-Source controls and zero-width BOM (`U+FEFF`).
/// - Normalizes `\r\n`, `\r`, `\n`, `\t`, `U+2028`, and `U+2029` to single ASCII spaces `' '`.
/// - Strips all remaining C0 (`0x00..=0x1F`), DEL (`0x7F`), and C1 (`0x80..=0x9F`) controls
///   including NUL (`\0`).
/// - Preserves legitimate Unicode (Arabic, CJK, accented Latin, 4-byte emoji, and ZWJ sequences).
pub fn sanitize_display(input: &str) -> String {
    if !has_unsafe_display_chars(input) {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\x1B' => consume_esc_sequence(&mut chars),
            '\u{009B}' => consume_csi(&mut chars),
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                if consume_string_sequence(&mut chars) == StringSeqEnd::RestartEsc {
                    consume_esc_sequence(&mut chars);
                }
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            '\u{FEFF}' => {}
            c if is_bidi_control(c) => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }

    out
}

/// Returns `true` if `input` contains any control characters, escape sequences, line separators,
/// BOM, or Unicode `BiDi` Trojan-Source controls that [`sanitize_display`] strips or normalizes.
pub fn has_unsafe_display_chars(input: &str) -> bool {
    input.chars().any(|c| {
        c.is_control() || is_bidi_control(c) || matches!(c, '\u{FEFF}' | '\u{2028}' | '\u{2029}')
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringSeqEnd {
    Terminated,
    RestartEsc,
}

fn consume_esc_sequence(chars: &mut Peekable<Chars<'_>>) {
    loop {
        let Some(&next) = chars.peek() else {
            return;
        };

        match next {
            // CSI: ESC [ ...
            '[' => {
                chars.next();
                consume_csi(chars);
                return;
            }
            // OSC (]), DCS (P), SOS (X), PM (^), APC (_): terminated by BEL or ST
            ']' | 'P' | 'X' | '^' | '_' => {
                chars.next();
                if consume_string_sequence(chars) == StringSeqEnd::RestartEsc {
                    continue;
                }
                return;
            }
            // nF escape sequence: intermediate 0x20..=0x2F+ followed by final 0x30..=0x7E
            c if ('\x20'..='\x2F').contains(&c) => {
                chars.next();
                while let Some(&ic) = chars.peek() {
                    if ('\x20'..='\x2F').contains(&ic) {
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Some(&fin) = chars.peek() {
                    if ('\x30'..='\x7E').contains(&fin) {
                        chars.next();
                    }
                }
                return;
            }
            // 2-byte escape sequence: ESC + 0x30..=0x7E (e.g. ESC c, ESC 7, ESC 8)
            c if ('\x30'..='\x7E').contains(&c) => {
                chars.next();
                return;
            }
            _ => return,
        }
    }
}

fn consume_csi(chars: &mut Peekable<Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('\x30'..='\x3F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if ('\x20'..='\x2F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek() {
        if ('\x40'..='\x7E').contains(&c) {
            chars.next();
        }
    }
}

fn consume_string_sequence(chars: &mut Peekable<Chars<'_>>) -> StringSeqEnd {
    while let Some(c) = chars.next() {
        match c {
            '\x07' | '\u{009C}' => return StringSeqEnd::Terminated,
            '\x1B' => {
                if chars.peek() == Some(&'\\') {
                    chars.next();
                    return StringSeqEnd::Terminated;
                }
                return StringSeqEnd::RestartEsc;
            }
            _ => {}
        }
    }
    StringSeqEnd::Terminated
}

/// Truncates `input` strictly on Unicode scalar (`char`) boundaries to at most `max_chars`
/// characters in `O(max_chars)` time, appending `…` when truncated.
///
/// Never byte-slices and never panics on Arabic, CJK, 4-byte emoji, ZWJ, or `max_chars == 0`.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = input.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_none() {
        prefix
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out: String = prefix.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

/// Sanitizes `input` via [`sanitize_display`] and truncates on Unicode scalar boundaries to at
/// most `max_chars` characters.
pub fn sanitize_and_truncate(input: &str, max_chars: usize) -> String {
    let clean = sanitize_display(input);
    truncate_chars(&clean, max_chars)
}

/// Parses an IPv4 or IPv6 literal, accepting optional RFC 3986 surrounding `[...]` brackets for
/// IPv6 literals (e.g. `"[2620:1ec:c11::200]"` -> `IpAddr::V6(...)`).
pub fn parse_ip_allow_brackets(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    None
}

/// Formats a typed `(IpAddr, port)` endpoint using canonical RFC 3986 `[ipv6]:port` brackets for
/// IPv6 and `ipv4:port` for IPv4.
pub fn format_addr_port(ip: IpAddr, port: u16) -> String {
    SocketAddr::new(ip, port).to_string()
}

/// Formats a string IP representation and `port` with RFC 3986 `[ipv6]:port` brackets whenever
/// `ip` is an unbracketed IPv6 literal, while sanitizing untrusted display text.
pub fn format_ip_port(ip: &str, port: u16) -> String {
    let clean = sanitize_display(ip);
    let trimmed = clean.trim();
    if let Some(parsed) = parse_ip_allow_brackets(trimmed) {
        return format_addr_port(parsed, port);
    }
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn strips_bidi_trojan_source_and_preserves_arabic_emoji_and_zwj() {
        let trojan = "updater_\u{202E}txt.exe\u{202C}";
        assert_eq!(sanitize_display(trojan), "updater_txt.exe");

        let all_bidi = concat!(
            "A",
            "\u{061C}",
            "\u{200E}\u{200F}",
            "\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}",
            "\u{2066}\u{2067}\u{2068}\u{2069}",
            "\u{FEFF}",
            "B"
        );
        assert_eq!(sanitize_display(all_bidi), "AB");
        assert!(!has_unsafe_display_chars(&sanitize_display(all_bidi)));

        let legit_unicode = r"C:\Users\أحمد\مجلد_الشبكة\🛡️_👨‍👩‍👧‍👦_svc.exe";
        assert_eq!(sanitize_display(legit_unicode), legit_unicode);
    }

    #[test]
    fn strips_7bit_and_8bit_ansi_csi_osc52_osc8_osc0_dcs_apc_and_controls_in_o1_stack() {
        // OSC 52 clipboard hijack
        assert_eq!(
            sanitize_display("proc\x1b]52;c;cHduZWQ=\x07.exe"),
            "proc.exe"
        );
        // OSC 8 hyperlink spoofing
        assert_eq!(
            sanitize_display("\x1b]8;;https://evil.example\x1b\\github.com\x1b]8;;\x1b\\"),
            "github.com"
        );
        // OSC 0 window title hijack
        assert_eq!(
            sanitize_display("host\x1b]0;FAKE TITLE\x07.local"),
            "host.local"
        );
        // CSI color/cursor/clear
        assert_eq!(
            sanitize_display("\x1b[31;1mALERT\x1b[2J\x1b[H\x1b[0m"),
            "ALERT"
        );
        // DCS & APC sequences
        assert_eq!(
            sanitize_display("a\x1bP1$r0m\x1b\\b\x1b_apc-payload\x07c"),
            "abc"
        );
        // 8-bit C1 CSI / OSC / DCS / APC
        assert_eq!(
            sanitize_display("1\u{009B}32m2\u{009D}52;c;YWJj\u{009C}3\u{009F}apc\u{009C}4"),
            "1234"
        );
        // Carriage return overwrite, CRLF, tabs, NUL, DEL, C0/C1
        assert_eq!(
            sanitize_display("spoof\roverwrite\r\nnext\tcol\0\x07\x08\x7F\u{0085}done"),
            "spoof overwrite next coldone"
        );
        // 50,000 consecutive unclosed OSC sequences must run iteratively in O(1) stack frames
        // without stack overflow even in unoptimized debug builds!
        let unclosed_osc_flood = format!("prefix{}\x07suffix", "\x1b]0;x".repeat(50_000));
        assert_eq!(sanitize_display(&unclosed_osc_flood), "prefixsuffix");
    }

    #[test]
    fn utf8_truncation_and_ipv6_brackets_never_panic() {
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("abc", 0), "");
        assert_eq!(truncate_chars("a", 1), "a");
        assert_eq!(truncate_chars("ab", 1), "…");
        assert_eq!(truncate_chars("أحمد عمار", 6), "أحمد …");
        assert_eq!(truncate_chars("🔒🔥🚀✨", 3), "🔒🔥…");

        let huge = "🌐أa".repeat(20_000);
        let t = sanitize_and_truncate(&huge, 25);
        assert_eq!(t.chars().count(), 25);
        assert!(t.ends_with('…'));

        assert_eq!(
            parse_ip_allow_brackets("[2620:1ec:c11::200]"),
            Some(IpAddr::V6(Ipv6Addr::new(
                0x2620, 0x01ec, 0x0c11, 0, 0, 0, 0, 0x0200
            )))
        );
        assert_eq!(
            parse_ip_allow_brackets("140.82.121.4"),
            Some(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)))
        );
        assert_eq!(parse_ip_allow_brackets("[140.82.121.4]"), None);
        assert_eq!(
            format_ip_port("2620:1ec:c11::200", 443),
            "[2620:1ec:c11::200]:443"
        );
        assert_eq!(
            format_ip_port("[2620:1ec:c11::200]", 443),
            "[2620:1ec:c11::200]:443"
        );
        assert_eq!(format_ip_port("140.82.121.4", 443), "140.82.121.4:443");
    }
}
