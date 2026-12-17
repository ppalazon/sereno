//! A scripted prompt provider for tests. Compiled only with the `scripted-provider` feature.
//!
//! The environment variable names a file with one answer per line, used in order, one per
//! question: `secret TEXT`, `secrets TEXT TEXT ...` (one text per field), `pasted-secrets TEXT TEXT ...` (the same, for a
//! user who pasted the passphrase), `cancel`, `timeout`,
//! `confirm`, `decline`, `no-display`, `wayland`, `grab-failed`. The position in the script is kept
//! in a file next to it (`<script>.pos`), so a script goes on where the previous process stopped:
//! the agent starts a new pinentry for every unlock. `SERENO_PINENTRY_TEST_LOG`, if set, names a file
//! that receives one line per question with the form as the dialog would have shown it (`Debug`
//! format), prefixed with the program's name. A question that the caller sends back for another
//! try (`PromptProvider::ask_until`) is one question with one log line and one script line per
//! try; each refusal adds a line `rejected <program>: <text>`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use sereno_dialog::{Answer, Form, PromptError, PromptProvider, Review};
use sereno_secmem::SecretBuf;

/// Answers questions from a script.
pub struct Scripted {
    script: PathBuf,
    log: Option<PathBuf>,
    program: String,
}

/// The provider the environment asks for, if it asks for one. `variable` names the script file.
#[must_use]
pub fn from_env(variable: &str) -> Option<Scripted> {
    let script = PathBuf::from(std::env::var_os(variable)?);
    Some(Scripted {
        script,
        log: std::env::var_os("SERENO_PINENTRY_TEST_LOG").map(PathBuf::from),
        program: std::env::current_exe()
            .ok()
            .and_then(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default(),
    })
}

impl Scripted {
    /// The next unused line of the script.
    fn next_answer(&self) -> Option<String> {
        let text = fs::read_to_string(&self.script).ok()?;
        let position = self.script.with_extension("pos");
        let used: usize = fs::read_to_string(&position)
            .ok()
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0);
        let answer = text.lines().nth(used)?.to_owned();
        fs::write(&position, (used + 1).to_string()).ok()?;
        Some(answer)
    }
}

fn secret(text: &str) -> Result<SecretBuf, PromptError> {
    SecretBuf::from_slice(text.as_bytes()).map_err(|e| PromptError::Failed(e.to_string()))
}

impl Scripted {
    fn log(&self, line: &str) {
        if let Some(path) = &self.log
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{line}");
        }
    }

    /// The next answer of the script.
    fn answer(&self) -> Result<Answer, PromptError> {
        let answer = self
            .next_answer()
            .ok_or_else(|| PromptError::Failed("the script has no more answers".to_owned()))?;
        let (word, rest) = answer.split_once(' ').unwrap_or((&answer, ""));
        match word {
            "secret" => Ok(Answer::Secrets {
                secrets: vec![secret(rest)?],
                pasted: false,
            }),
            // `pasted-secrets` is `secrets` for a user who pasted the passphrase.
            "secrets" | "pasted-secrets" => rest
                .split(' ')
                .map(secret)
                .collect::<Result<Vec<_>, _>>()
                .map(|secrets| Answer::Secrets {
                    secrets,
                    pasted: word == "pasted-secrets",
                }),
            "confirm" => Ok(Answer::Confirmed),
            "decline" => Err(PromptError::NotConfirmed),
            "cancel" => Err(PromptError::Cancelled),
            "timeout" => Err(PromptError::TimedOut),
            "no-display" => Err(PromptError::NoDisplay),
            "wayland" => Err(PromptError::WaylandOnly),
            "grab-failed" => Err(PromptError::GrabFailed("scripted".to_owned())),
            other => Err(PromptError::Failed(format!("bad script word {other:?}"))),
        }
    }
}

impl PromptProvider for Scripted {
    fn ask(&mut self, form: &Form) -> Result<Answer, PromptError> {
        self.log(&format!("{} {form:?}", self.program));
        self.answer()
    }

    fn ask_until(
        &mut self,
        form: &Form,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Answer, PromptError> {
        self.log(&format!("{} {form:?}", self.program));
        loop {
            let answer = self.answer()?;
            match review(&answer) {
                Review::Done => return Ok(answer),
                Review::Retry(text) => self.log(&format!("rejected {}: {text}", self.program)),
            }
        }
    }
}
