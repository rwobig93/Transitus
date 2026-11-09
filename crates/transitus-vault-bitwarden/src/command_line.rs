//! A `bw` command line for the user to run in their own shell, such as the `bw login` that
//! has to happen before Transitus can unlock a source.

use std::path::PathBuf;

/// A program, its arguments and the environment variables it must see. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Set for this command only.
    pub env: Vec<(String, PathBuf)>,
}

impl ShellCommand {
    /// For sh, bash and zsh: `NAME='value' '/path/to/bw' login`. The variables apply to this
    /// one command and do not stay set in the shell.
    pub fn posix(&self) -> String {
        let mut words: Vec<String> = self
            .env
            .iter()
            .map(|(name, value)| format!("{name}={}", posix_quote(&value.to_string_lossy())))
            .collect();
        words.push(posix_quote(&self.program.to_string_lossy()));
        words.extend(self.args.iter().map(|arg| posix_quote(arg)));
        words.join(" ")
    }

    /// For PowerShell: sets the variables, runs the program, then removes them again, so the
    /// user's later `bw` commands in that window keep their own data directory.
    pub fn powershell(&self) -> String {
        let mut call = format!("& {}", powershell_quote(&self.program.to_string_lossy()));
        for arg in &self.args {
            call.push(' ');
            call.push_str(&powershell_quote(arg));
        }
        let mut parts: Vec<String> = self
            .env
            .iter()
            .map(|(name, value)| {
                format!(
                    "$env:{name} = {}",
                    powershell_quote(&value.to_string_lossy())
                )
            })
            .collect();
        parts.push(call);
        parts.extend(
            self.env
                .iter()
                .map(|(name, _)| format!("Remove-Item Env:{name}")),
        );
        parts.join("; ")
    }

    /// [`Self::powershell`] on Windows, [`Self::posix`] elsewhere.
    pub fn for_this_platform(&self) -> String {
        if cfg!(windows) {
            self.powershell()
        } else {
            self.posix()
        }
    }
}

fn is_plain(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '='))
}

fn posix_quote(word: &str) -> String {
    if is_plain(word) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// PowerShell treats the typographic single quotes as quotes too; each is doubled.
fn powershell_quote(word: &str) -> String {
    if is_plain(word) && !word.contains(':') {
        return word.to_owned();
    }
    let mut quoted = String::with_capacity(word.len() + 2);
    quoted.push('\'');
    for c in word.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(program: &str, data_dir: Option<&str>) -> ShellCommand {
        ShellCommand {
            program: PathBuf::from(program),
            args: vec!["login".to_owned()],
            env: data_dir
                .map(|dir| ("BITWARDENCLI_APPDATA_DIR".to_owned(), PathBuf::from(dir)))
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn posix_sets_the_data_dir_for_the_one_command() {
        let command = login(
            "/usr/bin/bw",
            Some("/home/me/.local/share/transitus/bw it's"),
        );
        assert_eq!(
            command.posix(),
            r"BITWARDENCLI_APPDATA_DIR='/home/me/.local/share/transitus/bw it'\''s' /usr/bin/bw login"
        );
    }

    #[test]
    fn posix_without_a_data_dir_is_the_bare_command() {
        assert_eq!(
            login("/opt/Bitwarden CLI/bw", None).posix(),
            "'/opt/Bitwarden CLI/bw' login"
        );
    }

    #[test]
    fn powershell_sets_and_removes_the_data_dir() {
        let command = login(
            r"C:\Users\me\AppData\Roaming\npm\bw.cmd",
            Some(r"C:\Users\me\AppData\Roaming\Transitus\credential-sources\x\bitwarden-cli"),
        );
        assert_eq!(
            command.powershell(),
            r"$env:BITWARDENCLI_APPDATA_DIR = 'C:\Users\me\AppData\Roaming\Transitus\credential-sources\x\bitwarden-cli'; & 'C:\Users\me\AppData\Roaming\npm\bw.cmd' login; Remove-Item Env:BITWARDENCLI_APPDATA_DIR"
        );
    }

    #[test]
    fn powershell_doubles_every_kind_of_single_quote() {
        assert_eq!(
            login("C:\\O'Brien\u{2019}s\\bw.exe", None).powershell(),
            "& 'C:\\O''Brien\u{2019}\u{2019}s\\bw.exe' login"
        );
    }
}
