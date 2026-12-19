// SPDX-License-Identifier: MIT
//! Runs the aurora-wifisync binary against a synthetic NVRAM v3 image and a
//! scratch NetworkManager directory.

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

const BANK_SIZE: usize = 0x10000;

/// A file as the versions before imported networks had a priority wrote it.
const OLD_PROFILE: &str = "[connection]\nid=Cafe\nuuid=0b0e4a57-6f0c-4a5e-8d53-0a4c3f1f7f10\ntype=wifi\n\n\
                           [wifi]\nmode=infrastructure\nssid=Cafe\n\n[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n";

/// An erased two-bank v3 store with a valid header in bank 0: no networks.
fn empty_v3_image() -> Vec<u8> {
    #[rustfmt::skip]
    const HEADER: [u8; 24] = [
        0x33, 0x56, 0x56, 0x4e, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0xfe, 0x5a, 0x01, 0x00,
        0x00, 0x40, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
    ];
    let mut data = vec![0xff; 2 * BANK_SIZE];
    data[..HEADER.len()].copy_from_slice(&HEADER);
    data
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("aurora-wifisync-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("connections")).unwrap();
        fs::write(dir.join("nvram.bin"), empty_v3_image()).unwrap();
        Scratch(dir)
    }

    fn profile(&self) -> PathBuf {
        self.0.join("connections/aurora-macos-43616665.nmconnection")
    }

    fn sync(&self) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_aurora-wifisync"))
            .arg("-d")
            .arg(self.0.join("nvram.bin"))
            .arg("sync")
            .arg("-c")
            .arg(self.0.join("connections"))
            .output()
            .unwrap();
        assert!(out.status.success(), "aurora-wifisync failed: {}", String::from_utf8_lossy(&out.stderr));
        out
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn old_profiles_get_the_lower_priority_when_nvram_has_no_networks() {
    let s = Scratch::new("no-networks");
    fs::write(s.profile(), OLD_PROFILE).unwrap();
    s.sync();
    let t = fs::read_to_string(s.profile()).unwrap();
    assert!(t.contains("type=wifi\nautoconnect-priority=-10\n\n[wifi]"), "{t}");
}
