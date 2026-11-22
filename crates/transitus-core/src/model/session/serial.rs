use serde::{Deserialize, Serialize};

use crate::model::{CredentialChoice, SerialLineOverrides, SerialLineSettings};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum DataBits {
    Five,
    Six,
    Seven,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum StopBits {
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SerialSessionConfig {
    pub port: String,
    /// The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit,
    /// no flow control).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baud_rate: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_bits: Option<DataBits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity: Option<Parity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_bits: Option<StopBits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_control: Option<FlowControl>,
    /// No proxy field: a serial port is a local device, not reachable via
    /// an HTTP/SOCKS/session proxy. Absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
}

impl SerialSessionConfig {
    pub fn line_overrides(&self) -> SerialLineOverrides {
        SerialLineOverrides {
            baud_rate: self.baud_rate,
            data_bits: self.data_bits,
            parity: self.parity,
            stop_bits: self.stop_bits,
            flow_control: self.flow_control,
        }
    }

    /// The line settings: the session's own units over the built-in baseline.
    pub fn line(&self) -> SerialLineSettings {
        self.line_overrides().effective()
    }

    /// This config with every line unit set to `line` (a connection's resolved values).
    pub fn with_line(&self, line: SerialLineSettings) -> Self {
        Self {
            baud_rate: Some(line.baud_rate),
            data_bits: Some(line.data_bits),
            parity: Some(line.parity),
            stop_bits: Some(line.stop_bits),
            flow_control: Some(line.flow_control),
            ..self.clone()
        }
    }
}

/// A shell on this computer: the detected default shell of the user, so nothing is stored yet.
/// Later settings are additive and every one has a default, so a file written by a newer build
/// still loads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
// The schema is closed for the API typings; serde still ignores unknown fields.
#[cfg_attr(feature = "jsonschema", schemars(deny_unknown_fields))]
#[serde(default)]
pub struct LocalShellConfig {}
