//! Which `Set-Cookie` lines of a site's answer name a cookie of the challenge
//! (NATIVE-CLEARANCE.md, C5). A cookie-consent plugin that deletes every cookie it does not
//! know deletes the clearance too, and the visitor meets the challenge again on each page.

/// The challenge's cookie that `line`, a `Set-Cookie` value, names; `None` for any other.
///
/// Read as a browser reads it (RFC 6265, 5.2): the name is before the first `=` of what is
/// before the first `;`, without the blanks around it. In any letter case, as nginx's
/// `$cookie_cfm_clearance` finds it: a site's `CFM_CLEARANCE` could stand in front of the
/// real one. Never by a prefix: another `cfm_` name is the site's own.
pub fn of_challenge(line: &[u8]) -> Option<&[u8]> {
    let pair = line.split(|&b| b == b';').next()?;
    let eq = pair.iter().position(|&b| b == b'=')?;
    let name = trim(&pair[..eq]);
    let is = |s: &[u8]| name.eq_ignore_ascii_case(s);
    if is(b"cfm_clearance") || is(b"cfm_ok") || is(b"cfm_chal") {
        return Some(name);
    }
    // the panel ports' own: cfm_clearance_p<port>
    const PORT: &[u8] = b"cfm_clearance_p";
    let (head, port) = name.split_at_checked(PORT.len())?;
    (head.eq_ignore_ascii_case(PORT) && !port.is_empty() && port.iter().all(u8::is_ascii_digit)).then_some(name)
}

/// Is `line` one the edge added itself? `edge`: those, one to a line. Byte for byte: a site's
/// near copy is the site's.
pub fn of_edge(line: &[u8], edge: &[u8]) -> bool {
    !line.is_empty() && edge.split(|&b| b == b'\n').any(|l| l == line)
}

/// Blanks as C's `isspace` has them.
fn trim(mut s: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t'..=b'\r');
    while let [b, rest @ ..] = s {
        if !blank(b) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., b] = s {
        if !blank(b) {
            break;
        }
        s = rest;
    }
    s
}
