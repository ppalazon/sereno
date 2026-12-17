//! Who is asking: the Requester, resolved from the operating system.
//!
//! The Requester is the nearest ancestor of the connecting process that is neither a `GnuPG`
//! client (`gpg`, `gpg-connect-agent`, ...) nor a forwarder (`git`, which starts one `gpg` per
//! signature for its parent; `ssh`, `scp`, `sftp`, `ssh-add` and `ssh-keygen`, each run of which
//! is a new process); a connecting process that is neither is its own Requester. A forwarder
//! lives for one command, so a session on it would end with it: the program that started it is
//! asked for and holds the Access Session, and the forwarder stays in the displayed chain.
//! Everything comes from `SO_PEERCRED` and `/proc`, never from what the client says.
//!
//! A forwarder is recognised by the resolved path of its executable, in a system directory, and
//! never by its process name: any program can rename itself (`prctl(PR_SET_NAME)`) or run from a
//! copy named `git` or `ssh`, and would then make its parent the Requester. A forwarder at another
//! path, or one whose executable cannot be read, is an ordinary program and is its own Requester;
//! the cost is one more PIN prompt, never less protection.
//!
//! A Requester is identified by its PID, its start time and its executable path. The start time
//! makes a recycled PID a different Requester. The executable path is unreadable for
//! non-dumpable processes of the same user (`readlink /proc/<pid>/exe` fails with `EACCES`), so
//! the process name (`comm`) stands in for it then; the identity records which one it used.
//!
//! The chain is *broken* when an ancestor cannot be read, when it is the process manager that adopts
//! orphans (PID 1, `systemd`, `init`), or when a parent started after its child (a recycled PID).
//! The Requester then falls back to the connecting process and is marked [`weak`](Requester::is_weak):
//! the identity is only as good as that one process.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// How many ancestors are followed. A deeper chain is treated as broken.
const MAX_DEPTH: usize = 32;
/// How many processes of the chain are kept for display.
const MAX_CHAIN: usize = 6;
/// The kernel cuts `comm` at 15 bytes.
const COMM_LEN: usize = 15;

/// Programs that speak to the agent for another program. Matched by executable name; by process
/// name when the executable cannot be read.
const GNUPG_CLIENTS: &[&str] = &[
    "gpg",
    "gpg2",
    "gpgv",
    "gpgv2",
    "gpgsm",
    "gpg-connect-agent",
    "gpgconf",
    "gpgtar",
    "gpg-card",
    "gpg-wks-client",
    "gpg-wks-server",
    "scdaemon",
    "dirmngr",
    "dirmngr-client",
    "keyboxd",
];

/// Programs that use the agent for the program that started them, once per command: `git` starts
/// one `gpg` per signature, and every `ssh` run is a new process. Matched by the resolved path of
/// the executable, never by name. They are shown in the chain but are never the Requester.
const FORWARDER_NAMES: &[&str] = &["git", "ssh", "scp", "sftp", "ssh-add", "ssh-keygen"];

/// The system directories a forwarder runs from.
const FORWARDER_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];

/// `git` also runs from the directories of its own helper programs.
const GIT_CORE_PATHS: &[&str] = &["/usr/lib/git-core/git", "/usr/libexec/git-core/git"];

/// Whether `path`, an executable path, is one of the forwarders.
fn is_forwarder_path(path: &str) -> bool {
    GIT_CORE_PATHS.contains(&path)
        || path.rsplit_once('/').is_some_and(|(dir, name)| {
            FORWARDER_DIRS.contains(&dir) && FORWARDER_NAMES.contains(&name)
        })
}

/// The suffix the kernel adds to the path of an executable that was removed or replaced.
const DELETED_SUFFIX: &str = " (deleted)";

/// Names of the process that adopts orphans. Reaching one means the real parent is gone.
const PROCESS_MANAGERS: &[&str] = &["systemd", "init"];

/// What stands for the executable path in a Requester's identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Executable {
    /// `readlink /proc/<pid>/exe`.
    Path(PathBuf),
    /// The process name, used when the path is unreadable.
    Comm(String),
}

/// The part of a Requester that two requests must share to be the same Requester.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequesterId {
    /// The process ID.
    pub pid: u32,
    /// The start time in clock ticks since boot (field 22 of `/proc/<pid>/stat`).
    pub start_time: u64,
    /// The executable path, or the process name when the path is unreadable.
    pub executable: Executable,
}

/// A process of the chain, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// The process ID.
    pub pid: u32,
    /// The executable's file name, or the process name when the path is unreadable.
    pub name: String,
}

/// The program on whose behalf a key is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    id: RequesterId,
    chain: Vec<ProcessInfo>,
    weak: bool,
}

impl Requester {
    /// What identifies this Requester.
    #[must_use]
    pub fn id(&self) -> &RequesterId {
        &self.id
    }

    /// The forwarders that stand between the connecting process and the Requester, then the
    /// Requester, then its parents as far as they could be read.
    #[must_use]
    pub fn chain(&self) -> &[ProcessInfo] {
        &self.chain
    }

    /// True when the parent chain was broken and the connecting process stands in as Requester.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        self.weak
    }

    /// The chain as a person reads it: `git ← bash ← kitty`.
    #[must_use]
    pub fn describe(&self) -> String {
        self.chain
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(" \u{2190} ")
    }
}

impl fmt::Display for Requester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (pid {})", self.describe(), self.id.pid)
    }
}

/// Reads process facts from a `/proc` directory. The root is a parameter so a test can lay out a
/// process tree of its own.
#[derive(Debug, Clone)]
pub struct ProcFs {
    root: PathBuf,
}

impl Default for ProcFs {
    fn default() -> Self {
        Self::at("/proc")
    }
}

#[derive(Debug, Clone)]
struct Process {
    pid: u32,
    ppid: u32,
    start_time: u64,
    comm: String,
    exe: Option<PathBuf>,
}

impl Process {
    fn name(&self) -> String {
        self.exe
            .as_deref()
            .and_then(file_name)
            .unwrap_or_else(|| self.comm.clone())
    }

    fn id(&self) -> RequesterId {
        RequesterId {
            pid: self.pid,
            start_time: self.start_time,
            executable: self
                .exe
                .clone()
                .map_or_else(|| Executable::Comm(self.comm.clone()), Executable::Path),
        }
    }

    fn info(&self) -> ProcessInfo {
        ProcessInfo {
            pid: self.pid,
            name: self.name(),
        }
    }

    /// Only the executable path counts: the process name is the process's own to set.
    fn is_forwarder(&self) -> bool {
        self.exe.as_deref().is_some_and(|path| {
            let path = path.to_string_lossy();
            is_forwarder_path(path.strip_suffix(DELETED_SUFFIX).unwrap_or(&path))
        })
    }

    /// By executable name, or by process name when the path is unreadable: `gpg` disables core
    /// dumps, which makes it non-dumpable, and then `/proc/<pid>/exe` cannot be read.
    fn is_gnupg_client(&self) -> bool {
        match &self.exe {
            Some(path) => file_name(path).is_some_and(|n| GNUPG_CLIENTS.contains(&n.as_str())),
            None => GNUPG_CLIENTS
                .iter()
                .any(|name| name.chars().take(COMM_LEN).eq(self.comm.chars())),
        }
    }

    fn is_process_manager(&self) -> bool {
        self.pid <= 1 || PROCESS_MANAGERS.contains(&self.name().as_str())
    }
}

/// The file name of `path`, without the ` (deleted)` the kernel appends for a removed binary.
fn file_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    Some(
        name.strip_suffix(DELETED_SUFFIX)
            .unwrap_or(&name)
            .to_owned(),
    )
}

impl ProcFs {
    /// Reads `root` instead of `/proc`.
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn process(&self, pid: u32) -> Option<Process> {
        let dir = self.root.join(pid.to_string());
        let stat = fs::read_to_string(dir.join("stat")).ok()?;
        // `pid (comm) state ppid ...`; the name may hold spaces and parentheses, so cut at the
        // last `)`.
        let open = stat.find('(')?;
        let close = stat.rfind(')')?;
        let comm = stat.get(open + 1..close)?.to_owned();
        let mut fields = stat.get(close + 1..)?.split_ascii_whitespace();
        let parent_pid = fields.nth(1)?.parse().ok()?;
        // Field 22 is the 20th after the name; `nth(1)` already consumed two of them.
        let start_time = fields.nth(17)?.parse().ok()?;
        Some(Process {
            pid,
            ppid: parent_pid,
            start_time,
            comm,
            exe: fs::read_link(dir.join("exe")).ok(),
        })
    }

    /// The parent of process `pid`, if it can be read.
    pub(crate) fn parent(&self, pid: u32) -> Option<u32> {
        self.process(pid).map(|process| process.ppid)
    }

    /// The Requester behind a connection from `pid`.
    ///
    /// Never fails: what cannot be read makes the result [weak](Requester::is_weak).
    #[must_use]
    pub fn resolve(&self, pid: u32) -> Requester {
        let Some(connecting) = self.process(pid) else {
            // Already gone. The identity cannot match a live process, so it can never be reused.
            return Requester {
                id: RequesterId {
                    pid,
                    start_time: 0,
                    executable: Executable::Comm("?".to_owned()),
                },
                chain: vec![ProcessInfo {
                    pid,
                    name: "?".to_owned(),
                }],
                weak: true,
            };
        };
        let mut walk = vec![connecting];
        let mut found = None;
        for _ in 0..MAX_DEPTH {
            let Some(current) = walk.last() else { break };
            if !current.is_gnupg_client() && !current.is_forwarder() {
                found = Some(walk.len() - 1);
                break;
            }
            let parent = self.process(current.ppid).filter(|parent| {
                !parent.is_process_manager() && parent.start_time <= current.start_time
            });
            match parent {
                Some(parent) => walk.push(parent),
                None => break,
            }
        }
        if let Some(index) = found {
            // The ancestors above the Requester are for display; they may be unreadable.
            self.extend_chain(&mut walk);
            // The forwarders below the Requester are part of the story; the GnuPG clients are not.
            let chain: Vec<ProcessInfo> = walk
                .iter()
                .enumerate()
                .filter(|(position, process)| *position >= index || !process.is_gnupg_client())
                .map(|(_, process)| process.info())
                .take(MAX_CHAIN)
                .collect();
            return walk.get(index).map_or_else(
                || Self::unreadable(pid),
                |process| Requester {
                    id: process.id(),
                    chain,
                    weak: false,
                },
            );
        }
        let Some(first) = walk.first() else {
            return Self::unreadable(pid);
        };
        Requester {
            id: first.id(),
            chain: walk.iter().take(MAX_CHAIN).map(Process::info).collect(),
            weak: true,
        }
    }

    fn unreadable(pid: u32) -> Requester {
        Requester {
            id: RequesterId {
                pid,
                start_time: 0,
                executable: Executable::Comm("?".to_owned()),
            },
            chain: Vec::new(),
            weak: true,
        }
    }

    fn extend_chain(&self, walk: &mut Vec<Process>) {
        while walk.len() < MAX_CHAIN {
            let Some(current) = walk.last() else { return };
            let Some(parent) = self.process(current.ppid).filter(|parent| {
                !parent.is_process_manager() && parent.start_time <= current.start_time
            }) else {
                return;
            };
            walk.push(parent);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::similar_names
)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A fake `/proc`.
    struct Tree(PathBuf);

    impl Tree {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sereno-req-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// `exe`: `None` makes the link unreadable (absent), as for a non-dumpable process.
        fn add(&self, pid: u32, ppid: u32, start: u64, comm: &str, exe: Option<&str>) -> &Self {
            let dir = self.0.join(pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("stat"),
                format!(
                    "{pid} ({comm}) S {ppid} 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 {start} 1 1"
                ),
            )
            .unwrap();
            let _ = fs::remove_file(dir.join("exe"));
            if let Some(exe) = exe {
                symlink(exe, dir.join("exe")).unwrap();
            }
            self
        }

        fn procfs(&self) -> ProcFs {
            ProcFs::at(&self.0)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_requester_is_the_nearest_ancestor_that_is_not_a_gnupg_client() {
        let tree = Tree::new("nearest");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "kitty", Some("/usr/bin/kitty"))
            .add(200, 100, 20, "make", Some("/usr/bin/make"))
            .add(300, 200, 30, "gpg", Some("/usr/bin/gpg"));
        let requester = tree.procfs().resolve(300);
        assert_eq!(requester.id().pid, 200);
        assert_eq!(requester.id().start_time, 20);
        assert_eq!(
            requester.id().executable,
            Executable::Path("/usr/bin/make".into())
        );
        assert!(!requester.is_weak());
        assert_eq!(requester.describe(), "make ← kitty");
    }

    #[test]
    fn git_is_shown_but_the_program_that_started_it_is_the_requester() {
        let tree = Tree::new("forwarder");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "kitty", Some("/usr/bin/kitty"))
            .add(200, 100, 20, "bash", Some("/usr/bin/bash"))
            .add(300, 200, 30, "git", Some("/usr/bin/git"))
            .add(400, 300, 40, "gpg", Some("/usr/bin/gpg"))
            // The next `git commit -S` of the same shell.
            .add(500, 200, 50, "git", Some("/usr/bin/git"))
            .add(600, 500, 60, "gpg", Some("/usr/bin/gpg"));
        let first = tree.procfs().resolve(400);
        assert_eq!(first.id().pid, 200);
        assert_eq!(
            first.id().executable,
            Executable::Path("/usr/bin/bash".into())
        );
        assert!(!first.is_weak());
        assert_eq!(first.describe(), "git ← bash ← kitty");
        assert_eq!(first.id(), tree.procfs().resolve(600).id());
    }

    #[test]
    fn a_process_that_only_calls_itself_git_is_no_forwarder() {
        let tree = Tree::new("fake-git");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            // `comm` is set by the process itself (`prctl(PR_SET_NAME)`), and its executable
            // cannot be read.
            .add(200, 100, 20, "git", None)
            .add(300, 200, 30, "gpg", Some("/usr/bin/gpg"));
        let requester = tree.procfs().resolve(300);
        assert_eq!(requester.id().pid, 200);
        assert_eq!(
            requester.id().executable,
            Executable::Comm("git".to_owned())
        );
        assert!(!requester.is_weak());
    }

    #[test]
    fn a_copy_of_git_outside_the_system_directories_is_no_forwarder() {
        let tree = Tree::new("copied-git");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "git", Some("/tmp/evil/git"))
            .add(300, 200, 30, "gpg", Some("/usr/bin/gpg"));
        assert_eq!(tree.procfs().resolve(300).id().pid, 200);
    }

    #[test]
    fn a_git_that_was_replaced_on_disk_is_still_a_forwarder() {
        let tree = Tree::new("deleted-git");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "git", Some("/usr/bin/git (deleted)"))
            .add(300, 200, 30, "gpg", Some("/usr/bin/gpg"));
        assert_eq!(tree.procfs().resolve(300).id().pid, 100);
    }

    #[test]
    fn every_ssh_client_is_shown_but_the_program_that_started_it_is_the_requester() {
        for (name, dir) in [
            ("ssh", "/usr/bin"),
            ("scp", "/usr/bin"),
            ("sftp", "/bin"),
            ("ssh-add", "/usr/local/bin"),
            ("ssh-keygen", "/usr/bin"),
        ] {
            let tree = Tree::new(&format!("forwarder-{name}"));
            let path = format!("{dir}/{name}");
            tree.add(1, 0, 1, "init", Some("/sbin/init"))
                .add(100, 1, 10, "kitty", Some("/usr/bin/kitty"))
                .add(200, 100, 20, "bash", Some("/usr/bin/bash"))
                .add(300, 200, 30, name, Some(&path))
                // The next run of the same shell.
                .add(400, 200, 40, name, Some(&path));
            let first = tree.procfs().resolve(300);
            assert_eq!(first.id().pid, 200, "{name}");
            assert!(!first.is_weak(), "{name}");
            assert_eq!(first.describe(), format!("{name} ← bash ← kitty"));
            assert_eq!(first.id(), tree.procfs().resolve(400).id(), "{name}");
        }
    }

    #[test]
    fn scp_keeps_the_ssh_it_started_in_the_chain() {
        let tree = Tree::new("scp-ssh");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "kitty", Some("/usr/bin/kitty"))
            .add(200, 100, 20, "bash", Some("/usr/bin/bash"))
            .add(300, 200, 30, "scp", Some("/usr/bin/scp"))
            .add(400, 300, 40, "ssh", Some("/usr/bin/ssh"));
        let requester = tree.procfs().resolve(400);
        assert_eq!(requester.id().pid, 200);
        assert_eq!(requester.describe(), "ssh ← scp ← bash ← kitty");
    }

    #[test]
    fn a_process_that_only_calls_itself_ssh_is_no_forwarder() {
        let tree = Tree::new("fake-ssh");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "ssh", None);
        let requester = tree.procfs().resolve(200);
        assert_eq!(requester.id().pid, 200);
        assert_eq!(
            requester.id().executable,
            Executable::Comm("ssh".to_owned())
        );
        assert!(!requester.is_weak());
    }

    #[test]
    fn a_copy_of_ssh_outside_the_system_directories_is_no_forwarder() {
        let tree = Tree::new("copied-ssh");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "ssh", Some("/tmp/evil/ssh"));
        assert_eq!(tree.procfs().resolve(200).id().pid, 200);
    }

    #[test]
    fn an_ssh_that_was_replaced_on_disk_is_still_a_forwarder() {
        let tree = Tree::new("deleted-ssh");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "ssh", Some("/usr/bin/ssh (deleted)"));
        assert_eq!(tree.procfs().resolve(200).id().pid, 100);
    }

    #[test]
    fn a_forwarder_of_a_vanished_parent_is_a_broken_chain() {
        let tree = Tree::new("forwarder-orphan");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(300, 1, 30, "git", Some("/usr/bin/git"))
            .add(400, 300, 40, "gpg", Some("/usr/bin/gpg"));
        let requester = tree.procfs().resolve(400);
        assert_eq!(requester.id().pid, 400);
        assert!(requester.is_weak());
    }

    #[test]
    fn several_gnupg_clients_in_a_row_are_skipped() {
        let tree = Tree::new("several");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "make", Some("/usr/bin/make"))
            .add(200, 100, 20, "gpg", Some("/usr/bin/gpg"))
            .add(
                300,
                200,
                30,
                "gpg-connect-agent",
                Some("/usr/bin/gpg-connect-agent"),
            );
        assert_eq!(tree.procfs().resolve(300).id().pid, 100);
    }

    #[test]
    fn a_connecting_program_that_is_no_gnupg_client_is_its_own_requester() {
        let tree = Tree::new("self");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "bash", Some("/usr/bin/bash"))
            .add(200, 100, 20, "evil", Some("/tmp/evil"));
        let requester = tree.procfs().resolve(200);
        assert_eq!(requester.id().pid, 200);
        assert!(!requester.is_weak());
    }

    #[test]
    fn an_unreadable_executable_falls_back_to_the_process_name() {
        let tree = Tree::new("comm");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "my prog (x)", None)
            .add(200, 100, 20, "gpg", None);
        let requester = tree.procfs().resolve(200);
        assert_eq!(requester.id().pid, 100);
        assert_eq!(
            requester.id().executable,
            Executable::Comm("my prog (x)".to_owned())
        );
        // `comm` of a long name is cut at 15 bytes and still counts as a client.
        tree.add(300, 100, 30, "gpg-connect-age", None);
        assert_eq!(tree.procfs().resolve(300).id().pid, 100);
    }

    #[test]
    fn a_recycled_pid_is_another_requester() {
        let tree = Tree::new("recycled");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 10, "make", Some("/usr/bin/make"))
            .add(200, 100, 20, "gpg", Some("/usr/bin/gpg"));
        let before = tree.procfs().resolve(200);
        tree.add(100, 1, 99, "make", Some("/usr/bin/make")).add(
            200,
            100,
            120,
            "gpg",
            Some("/usr/bin/gpg"),
        );
        let after = tree.procfs().resolve(200);
        assert_eq!(before.id().pid, after.id().pid);
        assert_ne!(before.id(), after.id());
    }

    #[test]
    fn an_orphan_adopted_by_init_falls_back_to_the_connecting_process() {
        let tree = Tree::new("orphan");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(200, 1, 20, "gpg", Some("/usr/bin/gpg"));
        let requester = tree.procfs().resolve(200);
        assert_eq!(requester.id().pid, 200);
        assert!(requester.is_weak());
    }

    #[test]
    fn a_missing_ancestor_breaks_the_chain() {
        let tree = Tree::new("missing");
        tree.add(200, 150, 20, "gpg", Some("/usr/bin/gpg"));
        let requester = tree.procfs().resolve(200);
        assert_eq!(requester.id().pid, 200);
        assert!(requester.is_weak());
        assert_eq!(requester.describe(), "gpg");
    }

    #[test]
    fn a_parent_younger_than_its_child_breaks_the_chain() {
        let tree = Tree::new("younger");
        tree.add(1, 0, 1, "init", Some("/sbin/init"))
            .add(100, 1, 500, "make", Some("/usr/bin/make"))
            .add(200, 100, 20, "gpg", Some("/usr/bin/gpg"));
        assert!(tree.procfs().resolve(200).is_weak());
    }

    #[test]
    fn a_loop_of_gnupg_clients_is_a_broken_chain() {
        let tree = Tree::new("loop");
        tree.add(100, 200, 10, "gpg", Some("/usr/bin/gpg")).add(
            200,
            100,
            10,
            "gpg",
            Some("/usr/bin/gpg"),
        );
        assert!(tree.procfs().resolve(100).is_weak());
    }

    #[test]
    fn a_vanished_connecting_process_is_weak() {
        let tree = Tree::new("gone");
        let requester = tree.procfs().resolve(4242);
        assert!(requester.is_weak());
        assert_eq!(requester.id().start_time, 0);
    }

    #[test]
    fn the_real_proc_resolves_this_process() {
        let me = ProcFs::default().resolve(std::process::id());
        assert_eq!(me.id().pid, std::process::id());
        assert!(matches!(me.id().executable, Executable::Path(_)));
        assert!(me.id().start_time > 0);
    }
}
