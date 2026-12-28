//! The data plane under test: a program that this one starts, stops and kills.

use std::path::Path;
use std::process::Stdio;

use serde::Deserialize;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::tool::Tool;

/// How to run the data plane under test. The README says what it has to do.
#[derive(Debug, Clone, Deserialize)]
pub struct Subject {
    /// The program and its first arguments. `describe`, `serve`, `backup <file>` or `restore <file>` is added.
    pub command: Vec<String>,
    pub tokens: Tokens,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tokens {
    pub caller: String,
    /// Another caller, on the same asset.
    pub other_caller: String,
    /// Unknown, expired or closed.
    pub refused: String,
    pub policy_refused: String,
    /// These three are absent when the source of agreements has no such case.
    pub mandate_required: Option<String>,
    pub mandate_refused: Option<String>,
    pub cannot_verify: Option<String>,
}

/// One case has its own directory, tool and process.
pub struct Running<'a> {
    subject: &'a Subject,
    dir: TempDir,
    pub tool: Tool,
    child: Option<Child>,
    pub address: String,
}

impl<'a> Running<'a> {
    pub async fn start(subject: &'a Subject) -> Result<Self, String> {
        let mut running = Self {
            subject,
            dir: tempfile::tempdir().map_err(|e| e.to_string())?,
            tool: Tool::start().await.map_err(|e| e.to_string())?,
            child: None,
            address: String::new(),
        };
        running.serve().await?;
        Ok(running)
    }

    pub async fn serve(&mut self) -> Result<(), String> {
        let mut child = self
            .command(&["serve"])?
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("the data plane doesn't start: {e}"))?;
        let stdout = child.stdout.take().ok_or("no standard output")?;
        let line = BufReader::new(stdout)
            .lines()
            .next_line()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("the data plane stopped before it gave its address")?;
        self.address = line.trim().to_owned();
        self.child = Some(child);
        Ok(())
    }

    /// At once, as a power cut would: the program can't prepare for it.
    pub async fn kill(&mut self) -> Result<(), String> {
        match self.child.take() {
            Some(mut child) => child.kill().await.map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    /// Runs `backup` or `restore` while nothing is served.
    pub async fn maintain(&self, what: &str, file: &Path) -> Result<(), String> {
        let file = file.to_str().ok_or("a path that isn't UTF-8")?;
        let status = self
            .command(&[what, file])?
            .status()
            .await
            .map_err(|e| e.to_string())?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| format!("`{what}` ended with {status}"))
    }

    /// What the program prints of itself. Neither a setting nor the tool is given to it.
    /// All its operations if `only` is empty.
    pub async fn describe(subject: &Subject, only: &[&str]) -> Result<Vec<u8>, String> {
        let (program, first) = subject.command.split_first().ok_or("no command")?;
        let output = Command::new(program)
            .args(first)
            .arg("describe")
            .args(only)
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!("`describe` ended with {}", output.status));
        }
        Ok(output.stdout)
    }

    pub fn file(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, arguments: &[&str]) -> Result<Command, String> {
        let (program, first) = self.subject.command.split_first().ok_or("no command")?;
        let mut command = Command::new(program);
        command
            .args(first)
            .args(arguments)
            .env("CONFORMANCE_DIR", self.file("data"))
            .env("CONFORMANCE_TOOL", &self.tool.address)
            .kill_on_drop(true);
        Ok(command)
    }
}
