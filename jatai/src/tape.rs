//! The game of Tetris the honeypot's bots play without knowing: every catch
//! presses one key, picked by what the bot was after. The tape is the presses
//! in order. The `/honeypot` page replays it through the CHIP-8 emulator, which
//! always turns the same tape into the same game.

/// Bounds what is saved and sent, whatever scanners do. A full tape is wound
/// back, and the bots start again on an empty board.
const LENGTH: usize = 1000;

/// The keys as the bundled Tetris reads them on the CHIP-8 keypad, each with
/// the traps that press it.
const KEYS: [(char, &[&str]); 4] = [
    // Rotate: looking for secrets in configuration.
    (
        '4',
        &[
            ".env files",
            "config files",
            "wp-config.php",
            "AWS credentials",
            "Docker configs",
            "kubeconfig",
            "Terraform state",
            "web.config",
            ".htaccess",
            "npm tokens",
            "PyPI tokens",
        ],
    ),
    // Left: looking for a way into the machine.
    (
        '5',
        &[
            "/etc/passwd",
            "/etc/shadow",
            "/proc",
            ".htpasswd",
            "authorized_keys",
            "SSH private keys",
            "shell history",
            "cloud metadata",
        ],
    ),
    // Right: looking for what was left lying around.
    (
        '6',
        &[
            "git credentials",
            ".git directories",
            ".svn directories",
            "SQL dumps",
            "phpinfo()",
            "Spring actuator",
            "Apache server-status",
            "CTF flags",
        ],
    ),
    // Drop: banging on a login page or a script.
    (
        '7',
        &["WordPress logins", "phpMyAdmin", "traversal and PHP probes"],
    ),
];

#[derive(Default)]
pub struct Tape(String);

impl Tape {
    /// Presses the key of the trap called `label`.
    pub fn record(&mut self, label: &str) {
        let Some((key, _)) = KEYS.iter().find(|(_, labels)| labels.contains(&label)) else {
            return;
        };
        if self.0.len() == LENGTH {
            self.0.clear();
        }
        self.0.push(*key);
    }

    /// Reads back a saved tape; `None` if it is not one.
    pub fn parse(text: &str) -> Option<Self> {
        let is_key = |c| KEYS.iter().any(|&(key, _)| key == c);
        (text.len() <= LENGTH && text.chars().all(is_key)).then(|| Self(text.into()))
    }

    /// One digit per press, oldest first.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_trap_presses_exactly_one_key() {
        for label in crate::honeypot::labels() {
            let keys = KEYS.iter().flat_map(|(_, labels)| labels.iter());
            assert_eq!(keys.filter(|&&l| l == label).count(), 1, "{label}");
        }
        let listed: usize = KEYS.iter().map(|(_, labels)| labels.len()).sum();
        assert_eq!(listed, crate::honeypot::labels().count(), "a trap is gone");
    }

    #[test]
    fn presses_are_kept_in_order_until_the_tape_is_full() {
        let mut tape = Tape::default();
        tape.record(".env files");
        tape.record("WordPress logins");
        assert_eq!(tape.as_str(), "47");

        for _ in 2..LENGTH {
            tape.record("/etc/passwd");
        }
        assert_eq!(tape.as_str().len(), LENGTH);
        tape.record("SQL dumps");
        assert_eq!(tape.as_str(), "6");
    }

    #[test]
    fn only_a_tape_reads_back_as_one() {
        assert_eq!(Tape::parse("4567").unwrap().as_str(), "4567");
        assert!(Tape::parse("45x7").is_none());
        assert!(Tape::parse(&"4".repeat(LENGTH + 1)).is_none());
    }
}
