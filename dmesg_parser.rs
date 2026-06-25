// file: dmesg_parser.rs
/*
 * Copyright 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Parser for kernel dmesg logs to detect KASAN/KFENCE bugs.

use regex::Regex;

const TIMESTAMP_RE: &str = r"^\[[^\]]+\]\s";

/// Parser that processes dmesg lines and extracts sanitized crash reports.
pub struct DmesgParser {
    report_ready: bool,
    current_report: String,
    current_title: String,
    current_tool: String,
    bug_pattern: Regex,
    ignore_pattern: Regex,
    addr64_pattern: Regex,
    task_line_pattern: Option<Regex>,
    task_delimiter_pattern: Option<Regex>,
}

impl Default for DmesgParser {
    fn default() -> Self {
        Self::new()
    }
}

impl DmesgParser {
    /// Creates a new `DmesgParser` instance with default KASAN/KFENCE patterns.
    pub fn new() -> Self {
        let bug_types = ["KFENCE", "KASAN"].join("|");
        let bug_re = format!("{TIMESTAMP_RE}\\[([0-9T\\s]+)\\]\\s(BUG: ({bug_types}):.*)");

        Self {
            report_ready: false,
            current_report: String::new(),
            current_title: String::new(),
            current_tool: String::new(),
            bug_pattern: Regex::new(&bug_re).unwrap(),
            ignore_pattern: Regex::new(r"([ _][Rx]..|raw): [0-9a-f]{16}|Hardware name:|Comm:")
                .unwrap(),
            addr64_pattern: Regex::new(r"\b(?:0x)?[0-9a-f]{16}\b").unwrap(),
            task_line_pattern: None,
            task_delimiter_pattern: None,
        }
    }

    /// Read a single line and process it as follows:
    /// 1. If we haven't seen a bug header, skip the current line unless it contains "BUG:".
    /// 2. If the current line does not contain the known task ID, skip it.
    /// 3. If the current line contains a delimiter ("====="), stop accepting new lines.
    /// 4. Otherwise strip potential sensitive data and append it to the report.
    pub fn process_line(&mut self, line: &str) {
        if self.report_ready {
            return;
        }

        // We haven't encountered a BUG: line yet.
        if self.current_report.is_empty() {
            if let Some(caps) = self.bug_pattern.captures(line) {
                let task_id = &caps[1];
                let task_re = format!("{TIMESTAMP_RE}\\[{}\\]\\s", regex::escape(task_id));

                self.task_line_pattern = Some(Regex::new(&task_re).unwrap());
                self.task_delimiter_pattern =
                    Some(Regex::new(&format!("{task_re}={{10,}}")).unwrap());

                self.current_title = caps[2].to_string();
                self.current_tool = caps[3].to_string();
                self.current_report = self.strip_sensitive_data(line);
            }
            return;
        }

        // If there is a delimiter, mark the current report as ready.
        if let Some(ref delim_pat) = self.task_delimiter_pattern {
            if delim_pat.is_match(line) {
                self.report_ready = true;
                return;
            }
        }

        if let Some(ref line_pat) = self.task_line_pattern {
            if line_pat.is_match(line) {
                self.current_report.push_str(&self.strip_sensitive_data(line));
            }
        }
    }

    /// Return true iff the current report is ready (terminated by delimiter).
    pub fn report_ready(&self) -> bool {
        self.report_ready
    }

    /// Return the tool (e.g., KASAN, KFENCE) that generated the report.
    pub fn report_type(&self) -> &str {
        &self.current_tool
    }

    /// Return the title of the currently collected report.
    pub fn report_title(&self) -> &str {
        &self.current_title
    }

    /// Return the report collected so far and reset the parser state.
    pub fn flush_report(&mut self) -> String {
        self.report_ready = false;
        std::mem::take(&mut self.current_report)
    }

    /// Strip sensitive data from lines (process names, hardware names, memory dumps, registers).
    fn strip_sensitive_data(&self, line: &str) -> String {
        if self.ignore_pattern.is_match(line) {
            return String::new();
        }

        let mut ret = line.to_string();
        for infix in ["Corrupted memory at ", " by task "] {
            if let Some(pos) = ret.find(infix) {
                ret.truncate(pos + infix.len());
                ret.push_str("DELETED\n");
            }
        }

        self.addr64_pattern.replace_all(&ret, "XXXXXXXXXXXXXXXX").into_owned()
    }
}
