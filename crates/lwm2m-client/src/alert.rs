/// Whether a device whose server has sent this DTLS alert needs other credentials, so that its
/// bootstrap server is the one to help. These are the alerts for which the specification recommends
/// "Fail" (LwM2M Transport 1.1, table 5.2.9.-1). After any other the next attempt may succeed.
///
/// `alert` is the number of the alert's description (RFC 5246, section 7.2). An
/// [`Endpoint`](crate::endpoint::Endpoint) goes by this. An application that has a
/// [`Client`](crate::Client) alone can too.
///
/// Before a handshake is done anyone can forge an alert. So never delete credentials because of one,
/// nor stop trying, and limit how often you bootstrap for it.
pub const fn needs_credentials(alert: u8) -> bool {
    matches!(alert, 42..=46 | 48 | 49 | 112..=115)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alerts_are_told_apart_as_the_table_has_them() {
        let fail = [42, 43, 44, 45, 46, 48, 49, 112, 113, 114, 115];
        for alert in 0..=u8::MAX {
            assert_eq!(needs_credentials(alert), fail.contains(&alert), "{alert}");
        }
    }
}
