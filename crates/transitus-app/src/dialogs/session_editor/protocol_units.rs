//! The protocol tab units of a protocol profile, moved between the profile and the carrier
//! session a profile mode form edits (see [`profile_mode`](super::profile_mode)).
//!
//! Only the units the protocol tabs edit are moved: the SSH authentication method, Kerberos
//! delegation, transfer mode, transfer limit and user name, the user name of VNC and FTP, the
//! transfer limit of FTP, the Telnet, serial, RDP, VNC and FTP groups and the remote action bar of
//! RDP and VNC. Every other unit of the profile stays as it is.

use transitus_core::model::{
    FtpOverrides, FtpProtocolProfile, FtpSessionConfig, LocalShellProtocolProfile, LoginOverrides,
    ProtocolConfig, RdpChannelOverrides, RdpOverrides, RdpProtocolProfile, ScpProtocolProfile,
    SerialLineOverrides, SerialProtocolProfile, SerialSessionConfig, SftpProtocolProfile,
    SshConnectionOverrides, SshProtocolProfile, SshSessionConfig, TelnetOverrides,
    TelnetProtocolProfile, TransferOverrides, VncDisplayOverrides, VncOverrides,
    VncProtocolProfile,
};

/// A profile whose protocol tab units the carrier session of a profile mode form holds.
pub trait ProtocolUnits {
    /// Copies the units the profile sets into `config`, the carrier of its protocol.
    fn load_units(&self, config: &mut ProtocolConfig);

    /// Copies the units of `config` back into the profile.
    fn store_units(&mut self, config: &ProtocolConfig);
}

/// The units of an SSH, SFTP or SCP profile the SSH tab edits.
fn load_ssh(
    config: &mut SshSessionConfig,
    ssh: &SshConnectionOverrides,
    login: &LoginOverrides,
    transfer: &TransferOverrides,
) {
    config.auth_method.clone_from(&ssh.auth_method);
    config.options.delegate_credentials = ssh.delegate_credentials;
    config.username.clone_from(&login.user_name);
    config.transfer_limit = transfer.transfer_limit;
}

fn store_ssh(
    config: &SshSessionConfig,
    ssh: &mut SshConnectionOverrides,
    login: &mut LoginOverrides,
    transfer: &mut TransferOverrides,
) {
    ssh.auth_method.clone_from(&config.auth_method);
    ssh.delegate_credentials = config.options.delegate_credentials;
    login.user_name.clone_from(&config.username);
    transfer.transfer_limit = config.transfer_limit;
}

impl ProtocolUnits for SshProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Ssh(config) = config {
            load_ssh(config, &self.ssh, &self.login, &self.transfer);
            config.transfer_mode = self.ssh_extras.transfer_mode;
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Ssh(config) = config {
            store_ssh(config, &mut self.ssh, &mut self.login, &mut self.transfer);
            self.ssh_extras.transfer_mode = config.transfer_mode;
        }
    }
}

impl ProtocolUnits for SftpProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Sftp(config) = config {
            load_ssh(config, &self.ssh, &self.login, &self.transfer);
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Sftp(config) = config {
            store_ssh(config, &mut self.ssh, &mut self.login, &mut self.transfer);
        }
    }
}

impl ProtocolUnits for ScpProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Scp(config) = config {
            load_ssh(config, &self.ssh, &self.login, &self.transfer);
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Scp(config) = config {
            store_ssh(config, &mut self.ssh, &mut self.login, &mut self.transfer);
        }
    }
}

impl ProtocolUnits for TelnetProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Telnet(config) = config {
            config.terminal_type.clone_from(&self.telnet.terminal_type);
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Telnet(config) = config {
            self.telnet = TelnetOverrides {
                terminal_type: config.terminal_type.clone(),
            };
        }
    }
}

fn load_serial(config: &mut SerialSessionConfig, line: &SerialLineOverrides) {
    config.baud_rate = line.baud_rate;
    config.data_bits = line.data_bits;
    config.parity = line.parity;
    config.stop_bits = line.stop_bits;
    config.flow_control = line.flow_control;
}

/// A local shell has no protocol tab.
impl ProtocolUnits for LocalShellProtocolProfile {
    fn load_units(&self, _: &mut ProtocolConfig) {}

    fn store_units(&mut self, _: &ProtocolConfig) {}
}

impl ProtocolUnits for SerialProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Serial(config) = config {
            load_serial(config, &self.serial);
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Serial(config) = config {
            self.serial = config.line_overrides();
        }
    }
}

impl ProtocolUnits for RdpProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Rdp(config) = config {
            let RdpOverrides {
                security,
                scale,
                monitors,
                clipboard,
                drive,
                smartcard,
                webauthn,
                webauthn_prompt,
                audio_output,
                h264,
                graphics_pipeline,
                action_bar_position,
                gateway,
            } = self.rdp.clone();
            config.action_bar_position = action_bar_position;
            config.gateway = gateway;
            config.security = security;
            config.display.scale_percent = scale;
            config.display.monitors = monitors;
            config.channels = RdpChannelOverrides {
                clipboard,
                drive,
                smartcard,
                webauthn,
                webauthn_prompt,
                audio_output,
                h264,
                graphics_pipeline,
            };
            config.action_bar = self.remote_desktop.action_bar;
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Rdp(config) = config {
            self.rdp = config.overrides();
            self.remote_desktop.action_bar = config.action_bar;
        }
    }
}

impl ProtocolUnits for VncProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Vnc(config) = config {
            let VncOverrides {
                security,
                allow_plaintext_credentials,
                view_only,
                scale,
                clipboard,
            } = self.vnc.clone();
            config.display = VncDisplayOverrides {
                security,
                allow_plaintext_credentials,
                username: self.login.user_name.clone(),
                view_only,
                scale,
                clipboard,
            };
            config.action_bar = self.remote_desktop.action_bar;
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Vnc(config) = config {
            self.vnc = config.overrides();
            self.login.user_name.clone_from(&config.display.username);
            self.remote_desktop.action_bar = config.action_bar;
        }
    }
}

fn load_ftp(
    config: &mut FtpSessionConfig,
    ftp: &FtpOverrides,
    login: &LoginOverrides,
    transfer: &TransferOverrides,
) {
    config.security = ftp.security;
    config.passive = ftp.passive;
    config.transfer_limit = transfer.transfer_limit;
    config.username.clone_from(&login.user_name);
}

impl ProtocolUnits for FtpProtocolProfile {
    fn load_units(&self, config: &mut ProtocolConfig) {
        if let ProtocolConfig::Ftp(config) = config {
            load_ftp(config, &self.ftp, &self.login, &self.transfer);
        }
    }

    fn store_units(&mut self, config: &ProtocolConfig) {
        if let ProtocolConfig::Ftp(config) = config {
            self.ftp = config.overrides();
            self.transfer = config.transfer_overrides();
            self.login.user_name.clone_from(&config.username);
        }
    }
}
