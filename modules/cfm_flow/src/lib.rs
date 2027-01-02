//! What cfm-edge asks CFM's daemon about a request, and what it makes of the answer (NATIVE-FLOW.md, step 3), without nginx:
//! the question's text and the key its answer is kept under (`question`), the answer as it comes over the socket (`reply`),
//! whether it may be kept (`answer`), where it is (`copies`), and when the daemon is not asked at all (`breaker`).
//!
//! And the POSTs that wait for their visitor to solve a challenge (`kept`; step 4), and what is done with a body (`body`; step 5.6).
//!
//! CFM's `cfm_decision.lua` did it before; its texts are the daemon's to read, so they are the same byte for byte.

pub mod tls_clients;
pub mod answer;
pub mod body;
pub mod breaker;
pub mod copies;
pub mod kept;
pub mod middle;
pub mod panel;
pub mod question;
pub mod reply;
pub mod seen;
pub mod settings;
pub mod stamp;
