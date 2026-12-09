//! The serial tab: its draft, edits and view.

use iced::widget::column;

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum SerialEdit {
    Device(String),
    BaudRate(String),
    DataBits(DataBits),
    Parity(Parity),
    StopBits(StopBits),
    FlowControl(FlowControl),
}

impl SerialEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::Device(_) => FieldId::SerialDevice,
            Self::BaudRate(_) => FieldId::SerialBaudRate,
            Self::DataBits(_) => FieldId::SerialDataBits,
            Self::Parity(_) => FieldId::SerialParity,
            Self::StopBits(_) => FieldId::SerialStopBits,
            Self::FlowControl(_) => FieldId::SerialFlowControl,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SerialForm {
    /// The device path or name, for example `COM3` or `/dev/ttyUSB0`; per session, never
    /// inherited.
    pub device: String,
    pub baud_rate: Unit<String>,
    pub data_bits: Unit<DataBits>,
    pub parity: Unit<Parity>,
    pub stop_bits: Unit<StopBits>,
    pub flow_control: Unit<FlowControl>,
}

impl SerialForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::SerialDevice => self.device.clone_from(&from.device),
            FieldId::SerialBaudRate => self.baud_rate.clone_from(&from.baud_rate),
            FieldId::SerialDataBits => self.data_bits = from.data_bits,
            FieldId::SerialParity => self.parity = from.parity,
            FieldId::SerialStopBits => self.stop_bits = from.stop_bits,
            FieldId::SerialFlowControl => self.flow_control = from.flow_control,
            _ => return false,
        }
        true
    }

    pub(super) fn from_config(config: &SerialSessionConfig) -> Self {
        Self {
            device: config.port.clone(),
            baud_rate: Unit::new(config.baud_rate.map(|baud| baud.to_string())),
            data_bits: Unit::new(config.data_bits),
            parity: Unit::new(config.parity),
            stop_bits: Unit::new(config.stop_bits),
            flow_control: Unit::new(config.flow_control),
        }
    }

    pub(super) fn edit(&mut self, edit: SerialEdit) {
        match edit {
            SerialEdit::Device(value) => self.device = value,
            SerialEdit::BaudRate(value) => self.baud_rate.set(value),
            SerialEdit::DataBits(value) => self.data_bits.set(value),
            SerialEdit::Parity(value) => self.parity.set(value),
            SerialEdit::StopBits(value) => self.stop_bits.set(value),
            SerialEdit::FlowControl(value) => self.flow_control.set(value),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::SerialBaudRate => self.baud_rate.reset(),
            FieldId::SerialDataBits => self.data_bits.reset(),
            FieldId::SerialParity => self.parity.reset(),
            FieldId::SerialStopBits => self.stop_bits.reset(),
            FieldId::SerialFlowControl => self.flow_control.reset(),
            _ => {}
        }
    }

    /// The baud rate the draft sets: `Ok(None)` while it inherits, `Err` when the text is no
    /// positive number.
    pub(super) fn baud(&self) -> Result<Option<u32>, ()> {
        self.baud_rate.get().map_or(Ok(None), |text| {
            text.trim()
                .parse::<u32>()
                .ok()
                .filter(|baud| *baud > 0)
                .map(Some)
                .ok_or(())
        })
    }

    pub(super) fn apply(&self, config: &mut SerialSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::SerialDevice) {
            config.port = self.device.trim().to_owned();
        }
        if policy.allows(FieldId::SerialBaudRate)
            && let Ok(baud) = self.baud()
        {
            config.baud_rate = baud;
        }
        if policy.allows(FieldId::SerialDataBits) {
            config.data_bits = self.data_bits.stored();
        }
        if policy.allows(FieldId::SerialParity) {
            config.parity = self.parity.stored();
        }
        if policy.allows(FieldId::SerialStopBits) {
            config.stop_bits = self.stop_bits.stored();
        }
        if policy.allows(FieldId::SerialFlowControl) {
            config.flow_control = self.flow_control.stored();
        }
    }

    pub(super) fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        let device = self.device.trim();
        if policy.allows(FieldId::SerialDevice)
            && (device.is_empty() || device.chars().any(char::is_control))
        {
            errors.push(FormError::new(
                FieldId::SerialDevice,
                ErrorKind::DeviceInvalid,
            ));
        }
        if policy.allows(FieldId::SerialBaudRate) && self.baud().is_err() {
            errors.push(FormError::new(
                FieldId::SerialBaudRate,
                ErrorKind::BaudRateInvalid,
            ));
        }
    }
}

/// The serial tab's own section: the device and its line settings.
pub(super) fn serial_view<'a>(fields: &FieldView<'_>, form: &SerialForm) -> Element<'a, Message> {
    fields.section(SectionId::Port, || serial_rows(fields, form))
}

fn serial_rows<'a>(fields: &FieldView<'_>, form: &SerialForm) -> Element<'a, Message> {
    let device = form.device.clone();
    let serial = |edit: SerialEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Serial(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().serial.as_ref();
    let baud = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.baud_rate,
        |r| r.baud_rate,
    );
    let inherited_baud = Inherited {
        value: baud.value.to_string(),
        source: baud.source,
    };
    column![
        fields.row(
            FieldId::SerialDevice,
            strings::EDITOR_LABEL_SERIAL_DEVICE,
            device.clone(),
            move || {
                fields
                    .input(
                        FieldId::SerialDevice,
                        strings::EDITOR_PLACEHOLDER_SERIAL_DEVICE,
                        &device,
                    )
                    .on_input(move |v| serial(SerialEdit::Device(v)))
                    .into()
            },
        ),
        rows.text(
            FieldId::SerialBaudRate,
            strings::EDITOR_LABEL_SERIAL_BAUD,
            strings::EDITOR_PLACEHOLDER_BAUD,
            &form.baud_rate,
            &inherited_baud,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Serial(SerialEdit::BaudRate(value)),
        ),
    ]
    .extend(serial_line_rows(fields, form))
    .spacing(ROW_GAP)
    .into()
}

/// The line settings of a serial port: data bits, parity, stop bits and flow control.
fn serial_line_rows<'a>(fields: &FieldView<'_>, form: &SerialForm) -> Vec<Element<'a, Message>> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().serial.as_ref();
    let data_bits = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.data_bits,
        |r| r.data_bits,
    );
    let parity = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.parity,
        |r| r.parity,
    );
    let stop_bits = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.stop_bits,
        |r| r.stop_bits,
    );
    let flow = rows.inherited(
        group,
        SerialLineSettings::builtin,
        |s| &s.flow_control,
        |r| r.flow_control,
    );
    vec![
        rows.pick(
            FieldId::SerialDataBits,
            strings::EDITOR_LABEL_SERIAL_DATA_BITS,
            &[],
            &form.data_bits,
            &data_bits,
            [
                DataBits::Five,
                DataBits::Six,
                DataBits::Seven,
                DataBits::Eight,
            ],
            |value| strings::data_bits_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::DataBits(value)),
        ),
        rows.pick(
            FieldId::SerialParity,
            strings::EDITOR_LABEL_SERIAL_PARITY,
            &[],
            &form.parity,
            &parity,
            [Parity::None, Parity::Odd, Parity::Even],
            |value| strings::parity_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::Parity(value)),
        ),
        rows.pick(
            FieldId::SerialStopBits,
            strings::EDITOR_LABEL_SERIAL_STOP_BITS,
            &[],
            &form.stop_bits,
            &stop_bits,
            [StopBits::One, StopBits::Two],
            |value| strings::stop_bits_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::StopBits(value)),
        ),
        rows.pick(
            FieldId::SerialFlowControl,
            strings::EDITOR_LABEL_SERIAL_FLOW,
            &[],
            &form.flow_control,
            &flow,
            [
                FlowControl::None,
                FlowControl::Software,
                FlowControl::Hardware,
            ],
            |value| strings::flow_control_label(*value).to_owned(),
            |value| ProtocolEdit::Serial(SerialEdit::FlowControl(value)),
        ),
    ]
}
