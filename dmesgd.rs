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

//! Daemon that parses kernel dmesg logs for bugs and uploads reports to DropBox.

use anyhow::{Context, Result, anyhow};
use dmesg_parser::DmesgParser;
use dropbox_rs::DropBoxManager;
use log::{error, info};
use rustutils::android::system_properties;
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const MAX_REPORTS: usize = 10;
const SENT_PATH: &str = "/data/misc/dmesgd/sent_reports.txt";
const UNKNOWN: &str = "UNKNOWN";

fn read_sent_reports() -> HashSet<String> {
    match fs::read_to_string(SENT_PATH) {
        Ok(content) => {
            let reports: HashSet<String> = content.lines().map(|s| s.to_string()).collect();
            info!("Read {} records from {}", reports.len(), SENT_PATH);
            reports
        }
        Err(_) => {
            error!("{} is empty", SENT_PATH);
            HashSet::new()
        }
    }
}

fn write_sent_reports(reports: &HashSet<String>) {
    let mut reports_vec: Vec<&String> = reports.iter().collect();
    reports_vec.sort();
    let content = reports_vec.into_iter().cloned().collect::<Vec<String>>().join("");
    if let Err(e) = fs::write(SENT_PATH, content) {
        error!("Failed to write to {}: {}", SENT_PATH, e);
    }
}

fn get_one_boot_header(pretty: &str, pname: &str) -> String {
    let value =
        system_properties::read(pname).unwrap_or(None).unwrap_or_else(|| UNKNOWN.to_string());
    format!("{}: {}\n", pretty, value)
}

fn get_boot_headers() -> String {
    let mut ret = get_one_boot_header("Build", "ro.build.fingerprint");
    ret.push_str(&get_one_boot_header("Hardware", "ro.product.board"));
    ret.push_str(&get_one_boot_header("Revision", "ro.revision"));
    ret.push_str(&get_one_boot_header("Bootloader", "ro.bootloader"));
    ret.push_str(&get_one_boot_header("Radio", "gsm.version.baseband"));

    let version = fs::read_to_string("/proc/version").unwrap_or_else(|_| UNKNOWN.to_string());
    ret.push_str(&format!("Kernel: {}\n\n", version));
    ret
}

fn store_report(tag: &str, report: &str) -> Result<()> {
    let boot_headers = get_boot_headers();
    let dropbox = DropBoxManager::new().context("Failed to create DropBoxManager")?;
    dropbox.add_text(tag, &(boot_headers + report)).context("Dropbox failed")?;
    Ok(())
}

fn process_dmesg(sent_reports: &mut HashSet<String>) -> Result<()> {
    let mut child =
        Command::new("dmesg").stdout(Stdio::piped()).spawn().context("popen() failed!")?;

    let stdout = child.stdout.take().context("Failed to open dmesg stdout")?;
    let reader = BufReader::new(stdout);
    let mut parser = DmesgParser::new();

    for line_result in reader.lines() {
        let mut line = line_result.context("Failed to read line from dmesg")?;
        if !line.ends_with('\n') {
            line.push('\n');
        }
        parser.process_line(&line);
        if parser.report_ready() {
            let tag = format!("SYSTEM_{}_ERROR_REPORT", parser.report_type());
            let title = parser.report_title().to_string();
            if !sent_reports.contains(&title)
                && sent_reports.len() < MAX_REPORTS
                && store_report(&tag, &parser.flush_report()).is_ok()
            {
                sent_reports.insert(title);
            }
        }
    }

    let status = child.wait().context("Failed to wait for dmesg process")?;
    if !status.success() {
        return Err(anyhow!("dmesg process exited with non-zero status: {:?}", status.code()));
    }
    Ok(())
}

fn main() -> Result<()> {
    android_logger::init_once(android_logger::Config::default().with_tag("dmesgd"));

    let mut sent_reports = read_sent_reports();
    let result = process_dmesg(&mut sent_reports);
    write_sent_reports(&sent_reports);
    result
}
