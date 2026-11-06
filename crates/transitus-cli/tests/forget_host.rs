//! `transitus-cli forget-host` as a person or script runs it: what it lists, what it removes
//! from each store, and how it ends. Every run points the data directory and the home
//! directory at temporary folders, so the machine's own stores are never read or touched.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use transitus_core::storage::FileLock;

const CLI: &str = env!("CARGO_BIN_EXE_transitus-cli");
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const FP_A: &str = "sha256:abababababababababababababababababababababababababababababababab";
const FP_B: &str = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const VNC_FP: &str = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";

struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn user_known_hosts(&self) -> PathBuf {
        self.home().join(".ssh").join("known_hosts")
    }

    fn write(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.data().join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, text).expect("write");
        path
    }

    fn forget(&self, args: &[&str]) -> Output {
        Command::new(CLI)
            .arg("forget-host")
            .args(args)
            .arg("--data-dir")
            .arg(self.data())
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .output()
            .expect("transitus-cli runs")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).expect("file")
}

fn stdout(output: &Output) -> String {
    text(&output.stdout)
}

#[test]
fn ssh_lists_without_changing_anything_and_yes_removes_only_the_matching_host() {
    let lab = Lab::new();
    let original = format!(
        "# keep me\n\
         srv {KEY}\n\
         srv,alias {KEY}\n\
         [srv]:2222 {KEY}\n\
         other {KEY}\n\
         *.wild,srv.wild {KEY}\n\
         * {KEY}\n\
         not a known hosts line\n"
    );
    let path = lab.write("ssh/known_hosts", &original);

    let listing = lab.forget(&["--protocol", "ssh", "SRV"]);

    assert_eq!(listing.status.code(), Some(0), "{}", text(&listing.stderr));
    let out = stdout(&listing);
    assert_eq!(out.matches("would remove").count(), 2, "{out}");
    assert!(out.contains("line 2") && out.contains("line 3"), "{out}");
    assert!(out.contains("kept") && out.contains("line 7"), "{out}");
    assert!(out.contains("run again with --yes"), "{out}");
    assert_eq!(read(&path), original, "a listing changes nothing");
    let dry = lab.forget(&["--protocol", "ssh", "srv", "--dry-run"]);
    assert_eq!(stdout(&dry), out);
    assert_eq!(read(&path), original);

    let removed = lab.forget(&["--protocol", "ssh", "srv", "--yes"]);

    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    let out = stdout(&removed);
    assert_eq!(out.matches("removed ").count(), 3, "{out}");
    assert!(out.contains("removed 2 entries"), "{out}");
    assert_eq!(
        read(&path),
        format!(
            "# keep me\n\
             alias {KEY}\n\
             [srv]:2222 {KEY}\n\
             other {KEY}\n\
             *.wild,srv.wild {KEY}\n\
             * {KEY}\n\
             not a known hosts line\n"
        )
    );
}

#[test]
fn an_explicit_port_selects_the_bracketed_ssh_entry() {
    let lab = Lab::new();
    let path = lab.write("ssh/known_hosts", &format!("srv {KEY}\n[srv]:2222 {KEY}\n"));

    let removed = lab.forget(&["--protocol", "ssh", "srv", "--port", "2222", "--yes"]);

    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    assert_eq!(read(&path), format!("srv {KEY}\n"));
}

#[test]
fn a_missing_file_or_no_match_is_nothing_to_remove() {
    let lab = Lab::new();
    for protocol in ["ssh", "rdp", "vnc", "ftps"] {
        let output = lab.forget(&["--protocol", protocol, "srv", "--yes"]);
        assert_eq!(output.status.code(), Some(0), "{protocol}");
        assert_eq!(stdout(&output).trim(), "nothing to remove", "{protocol}");
    }
    assert!(!lab.data().exists(), "nothing was created");

    let ssh = lab.write("ssh/known_hosts", &format!("other {KEY}\n"));
    let rdp = lab.write("rdp/certificates", &format!("other:3389 {FP_A}\n"));
    for protocol in ["ssh", "rdp"] {
        let output = lab.forget(&["--protocol", protocol, "srv", "--yes"]);
        assert_eq!(output.status.code(), Some(0), "{protocol}");
        assert_eq!(stdout(&output).trim(), "nothing to remove", "{protocol}");
    }
    assert_eq!(read(&ssh), format!("other {KEY}\n"));
    assert_eq!(read(&rdp), format!("other:3389 {FP_A}\n"));
}

#[test]
fn rdp_and_ftps_pins_are_removed_by_host_and_port_with_the_default_ports() {
    let lab = Lab::new();
    for (protocol, relative, port) in [
        ("rdp", "rdp/certificates", 3389),
        ("ftps", "ftp/certificates", 21),
    ] {
        let header = "# Transitus pins (endpoint sha256:<fingerprint>)\n";
        let original = format!(
            "{header}srv:{port} {FP_A}\nSrv:2222 {FP_B}\nother:{port} {FP_B}\n\
             [::1]:{port} {FP_A}\nsrv:{port} sha256:damaged\ngarbage line\n"
        );
        let path = lab.write(relative, &original);

        let listing = lab.forget(&["--protocol", protocol, "SRV"]);
        assert_eq!(listing.status.code(), Some(0), "{protocol}");
        assert_eq!(stdout(&listing).matches("would remove").count(), 1);
        assert_eq!(
            read(&path),
            original,
            "{protocol}: a listing changes nothing"
        );

        let removed = lab.forget(&["--protocol", protocol, "SRV", "--yes"]);
        assert_eq!(removed.status.code(), Some(0), "{protocol}");
        assert!(stdout(&removed).contains("removed 1 entry"), "{protocol}");
        assert_eq!(
            read(&path),
            original.replace(&format!("srv:{port} {FP_A}\n"), ""),
            "{protocol}"
        );

        let v6 = lab.forget(&["--protocol", protocol, "::1", "--yes"]);
        assert_eq!(v6.status.code(), Some(0), "{protocol}");
        assert!(!read(&path).contains("[::1]"), "{protocol}");

        let other_port = lab.forget(&["--protocol", protocol, "srv", "--port", "2222", "--yes"]);
        assert_eq!(other_port.status.code(), Some(0), "{protocol}");
        let left = read(&path);
        assert!(!left.contains("Srv:2222"), "{protocol}: {left}");
        assert!(left.contains("other:") && left.contains("sha256:damaged"));
        assert!(left.starts_with(header) && left.ends_with("garbage line\n"));
    }
}

#[test]
fn a_pinned_rd_gateway_certificate_goes_with_the_rdp_pin_of_the_same_endpoint() {
    let lab = Lab::new();
    let servers = format!("gw.example:443 {FP_A}\nother:443 {FP_B}\n");
    let gateways = format!("gw.example:443 {FP_A}\nother:443 {FP_B}\ngw.example:8443 {FP_B}\n");
    let server_file = lab.write("rdp/certificates", &servers);
    let gateway_file = lab.write("rdp/gateway-certificates", &gateways);

    let listing = lab.forget(&["--protocol", "rdp", "gw.example", "--port", "443"]);
    assert_eq!(listing.status.code(), Some(0));
    assert_eq!(stdout(&listing).matches("would remove").count(), 2);
    assert_eq!(read(&gateway_file), gateways, "a listing changes nothing");

    let removed = lab.forget(&["--protocol", "rdp", "gw.example", "--port", "443", "--yes"]);
    assert_eq!(removed.status.code(), Some(0));
    assert!(stdout(&removed).contains("removed 2 entries"));
    assert_eq!(read(&server_file), format!("other:443 {FP_B}\n"));
    assert_eq!(
        read(&gateway_file),
        format!("other:443 {FP_B}\ngw.example:8443 {FP_B}\n")
    );
}

#[test]
fn only_rdp_looks_at_the_gateway_pins() {
    let lab = Lab::new();
    let gateways = format!("srv:21 {FP_A}\n");
    let gateway_file = lab.write("rdp/gateway-certificates", &gateways);
    lab.write("ftp/certificates", &format!("srv:21 {FP_A}\n"));

    let removed = lab.forget(&["--protocol", "ftps", "srv", "--yes"]);

    assert_eq!(removed.status.code(), Some(0));
    assert_eq!(read(&gateway_file), gateways);
}

#[test]
fn vnc_pins_of_both_kinds_are_removed_and_other_lines_stay() {
    let lab = Lab::new();
    let original = format!(
        "# comment\n\
         srv 5900 tls {VNC_FP}\n\
         SRV 5900 ra2 {VNC_FP} display=ab-cd\n\
         srv 5901 tls {VNC_FP}\n\
         other 5900 tls {VNC_FP}\n\
         srv 5900 tls damaged-fingerprint\n\
         garbage\n"
    );
    let path = lab.write("vnc/known_servers", &original);

    let listing = lab.forget(&["--protocol", "vnc", "srv"]);
    assert_eq!(listing.status.code(), Some(0), "{}", text(&listing.stderr));
    assert_eq!(stdout(&listing).matches("would remove").count(), 3);
    assert_eq!(read(&path), original);

    let removed = lab.forget(&["--protocol", "vnc", "srv", "--yes"]);

    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    assert!(stdout(&removed).contains("removed 3 entries"));
    assert_eq!(
        read(&path),
        format!("# comment\nsrv 5901 tls {VNC_FP}\nother 5900 tls {VNC_FP}\ngarbage\n")
    );
}

#[test]
fn matches_in_the_users_openssh_file_are_reported_and_never_edited() {
    let lab = Lab::new();
    lab.write("ssh/known_hosts", &format!("srv {KEY}\n"));
    let theirs = format!("# mine\nsrv {KEY}\nother {KEY}\n");
    std::fs::create_dir_all(lab.user_known_hosts().parent().expect("dir")).expect("dir");
    std::fs::write(lab.user_known_hosts(), &theirs).expect("write");

    let removed = lab.forget(&["--protocol", "ssh", "srv", "--yes"]);

    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    let out = stdout(&removed);
    assert!(out.contains("removed 1 entry"), "{out}");
    assert!(out.contains("found in"), "{out}");
    assert!(out.contains("line 2"), "{out}");
    assert!(out.contains("ssh-keygen -R srv"), "{out}");
    assert_eq!(read(&lab.user_known_hosts()), theirs);

    let only_theirs = lab.forget(&["--protocol", "ssh", "other", "--yes"]);
    assert!(stdout(&only_theirs).contains("nothing to remove"));
    assert!(stdout(&only_theirs).contains("found in"));
}

#[test]
fn a_store_another_process_is_writing_ends_with_exit_4() {
    let lab = Lab::new();
    let original = format!("srv {KEY}\n");
    let ssh = lab.write("ssh/known_hosts", &original);
    let held = FileLock::try_acquire(ssh.parent().expect("dir")).expect("lock");

    let busy = lab.forget(&["--protocol", "ssh", "srv", "--yes", "--lock-wait", "0"]);
    let listing = lab.forget(&["--protocol", "ssh", "srv"]);

    assert_eq!(busy.status.code(), Some(4));
    assert!(
        text(&busy.stderr).contains("--lock-wait"),
        "{}",
        text(&busy.stderr)
    );
    assert_eq!(listing.status.code(), Some(0), "a listing needs no lock");
    assert_eq!(read(&ssh), original);
    drop(held);

    let pins = lab.write("rdp/certificates", &format!("srv:3389 {FP_A}\n"));
    let held = FileLock::try_acquire(pins.parent().expect("dir")).expect("lock");
    let busy = lab.forget(&["--protocol", "rdp", "srv", "--yes", "--lock-wait", "0"]);
    assert_eq!(busy.status.code(), Some(4));
    drop(held);
    let freed = lab.forget(&["--protocol", "rdp", "srv", "--yes", "--lock-wait", "0"]);
    assert_eq!(freed.status.code(), Some(0));
}

#[test]
fn an_unreadable_store_is_an_internal_error_and_stays_as_it_was() {
    let lab = Lab::new();
    let big = "#".repeat(1024 * 1024 + 1);
    let path = lab.write("rdp/certificates", &big);

    let output = lab.forget(&["--protocol", "rdp", "srv", "--yes"]);

    assert_eq!(output.status.code(), Some(7), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("larger than 1 MiB"));
    assert_eq!(read(&path), big);
}

#[test]
fn bad_arguments_are_usage_errors() {
    let lab = Lab::new();
    for args in [
        &["--protocol", "telnet", "srv"][..],
        &["--protocol", "ssh"],
        &["srv"],
        &["--protocol", "ssh", "bad*host"],
        &["--protocol", "rdp", "two words"],
        &["--protocol", "ssh", "srv", "--yes", "--dry-run"],
    ] {
        let output = lab.forget(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(stdout(&output).is_empty(), "{args:?}");
    }
}
