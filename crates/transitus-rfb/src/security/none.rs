use super::SecurityType;

/// Wire value of the `None` security type (RFC 6143 section 7.2.1).
pub const NONE_ID: u8 = 1;

/// RFB security type 1: no authentication, no transport confidentiality.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoneSecurity;

impl SecurityType for NoneSecurity {
    fn id(&self) -> u8 {
        NONE_ID
    }

    fn name(&self) -> &'static str {
        "None"
    }

    fn is_weak(&self) -> bool {
        true
    }

    fn preference(&self) -> u8 {
        10
    }
}
