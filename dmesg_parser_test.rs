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

use dmesg_parser::DmesgParser;

struct DmesgParserTest {
    parser: DmesgParser,
    parsed_report: String,
}

impl DmesgParserTest {
    fn new() -> Self {
        Self { parser: DmesgParser::new(), parsed_report: String::new() }
    }

    fn read_lines(&mut self, lines: &[&str]) {
        for line in lines {
            self.parser.process_line(line);
        }
    }

    fn check_report(&mut self, lines: &[&str]) -> bool {
        if !self.parser.report_ready() {
            return false;
        }
        self.parsed_report = self.parser.flush_report();

        let report = lines.concat();
        assert_eq!(report, self.parsed_report);
        report == self.parsed_report
    }
}

#[test]
fn test_simple_kasan_report() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  495.412333] [    T1] init: this line will be dropped\n",
        "[  495.412345] [ T9971] ==================================================================\n",
        "[  495.496694] [ T9971] BUG: KASAN: invalid-access in crash_write+0x134/0x140\n",
        "[  495.712345] [ T9971] ==================================================================\n",
        "[  495.767899] [ T9971] logs after the separator do not belong to report\n",
    ];

    let report_lines =
        ["[  495.496694] [ T9971] BUG: KASAN: invalid-access in crash_write+0x134/0x140\n"];

    t.read_lines(&in_lines);
    assert!(t.parser.report_ready());
    assert_eq!("KASAN", t.parser.report_type());
    assert_eq!("BUG: KASAN: invalid-access in crash_write+0x134/0x140", t.parser.report_title());
    assert!(t.check_report(&report_lines));
}

#[test]
fn test_stripped_kasan_report() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  495.412333] [    T1] init: this line will be dropped\n",
        "[  495.412345] [ T9971] ==================================================================\n",
        "[  495.496694] [ T9971] BUG: KASAN: invalid-access in crash_write+0x134/0x140\n",
        "[  495.501234] [  T333] random_process: interleaving output with our error report\n",
        "[  495.503671] [ T9971] Read at addr f0ffff87c23fdf7f by task sh/9971\n",
        "[  495.510025] [ T9971] Pointer tag: [f0], memory tag: [fe]\n",
        "[  495.515400] [ T9971] \n",
        "[  495.667603] [ T9971] raw: 4000000000010200 0000000000000000 0000000000000000 0000000100200020\n",
        "[  495.667634] [ T9971] raw: dead000000000100 dead000000000200 ffffffc14900fc00 0000000000000000\n",
        "[  495.712345] [ T9971] ==================================================================\n",
        "[  495.767899] [ T9971] logs after the separator do not belong to report\n",
    ];

    let report_lines = [
        "[  495.496694] [ T9971] BUG: KASAN: invalid-access in crash_write+0x134/0x140\n",
        "[  495.503671] [ T9971] Read at addr XXXXXXXXXXXXXXXX by task DELETED\n",
        "[  495.510025] [ T9971] Pointer tag: [f0], memory tag: [fe]\n",
        "[  495.515400] [ T9971] \n",
    ];

    t.read_lines(&in_lines);
    assert!(t.parser.report_ready());
    assert_eq!("KASAN", t.parser.report_type());
    assert_eq!("BUG: KASAN: invalid-access in crash_write+0x134/0x140", t.parser.report_title());
    assert!(t.check_report(&report_lines));
}

#[test]
fn test_simple_kfence_report() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  495.412333] [    T1] init: this line will be dropped\n",
        "[  495.412345] [ T9971] ==================================================================\n",
        "[  495.496694] [ T9971] BUG: KFENCE: memory corruption in test_corruption+0x98/0x19c\n",
        "[  495.712345] [ T9971] ==================================================================\n",
        "[  495.767899] [ T9971] logs after the separator do not belong to report\n",
    ];

    let report_lines =
        ["[  495.496694] [ T9971] BUG: KFENCE: memory corruption in test_corruption+0x98/0x19c\n"];

    t.read_lines(&in_lines);
    assert!(t.parser.report_ready());
    assert_eq!("KFENCE", t.parser.report_type());
    assert_eq!(
        "BUG: KFENCE: memory corruption in test_corruption+0x98/0x19c",
        t.parser.report_title()
    );
    assert!(t.check_report(&report_lines));
}

#[test]
fn test_stripped_kfence_report() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  200.412333] [    T1] init: this line will be dropped\n",
        "[  213.648234] [ T8752] ==================================================================\n",
        "[  213.648253] [ T8752] BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174\n",
        "[  213.648262] [ T8752] Out-of-bounds write at 0xffffff8938a05000 (4096B left of kfence-#2):\n",
        "[  213.648270] [ T8752]  crash_write+0x14c/0x174\n",
        "[  213.648367] [ T8752] kfence-#2 [0xffffff8938a06000-0xffffff8938a0603f, size=64, cache=kmalloc-128] allocated by task 1:\n",
        "[  213.648471] [ T8752] CPU: 1 PID: 8752 Comm: sh Tainted: G         C O\n",
        "[  213.648478] [ T8752] Hardware name: Phone 1\n",
        "[  213.648498] [ T8752] ==================================================================\n",
        "[  495.767899] [ T8752] logs after the separator do not belong to report\n",
    ];

    let report_lines = [
        "[  213.648253] [ T8752] BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174\n",
        "[  213.648262] [ T8752] Out-of-bounds write at XXXXXXXXXXXXXXXX (4096B left of kfence-#2):\n",
        "[  213.648270] [ T8752]  crash_write+0x14c/0x174\n",
        "[  213.648367] [ T8752] kfence-#2 [XXXXXXXXXXXXXXXX-XXXXXXXXXXXXXXXX, size=64, cache=kmalloc-128] allocated by task DELETED\n",
    ];

    t.read_lines(&in_lines);
    assert!(t.parser.report_ready());
    assert_eq!("KFENCE", t.parser.report_type());
    assert_eq!(
        "BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174",
        t.parser.report_title()
    );
    assert!(t.check_report(&report_lines));
}

#[test]
fn test_partial_report() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  213.648234] [ T8752] ==================================================================\n",
        "[  213.648253] [ T8752] BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174\n",
        "[  213.648262] [ T8752] Out-of-bounds write at 0xffffff8938a05000 (4096B left of kfence-#2):\n",
        "[  213.648270] [ T8752]  crash_write+0x14c/0x174\n",
    ];

    t.read_lines(&in_lines);
    assert!(!t.parser.report_ready());
}

#[test]
fn test_two_reports() {
    let mut t = DmesgParserTest::new();
    let in_lines = [
        "[  200.412333] [    T1] init: this line will be dropped\n",
        "[  213.648234] [ T8752] ==================================================================\n",
        "[  213.648253] [ T8752] BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174\n",
        "[  213.648262] [ T8752] Out-of-bounds write at 0xffffff8938a05000 (4096B left of kfence-#2):\n",
        "[  214.648234] [ T9971] ==================================================================\n",
        "[  215.496694] [ T9971] BUG: KFENCE: memory corruption in test_corruption+0x98/0x19c\n",
        "[  216.648270] [ T8752]  crash_write+0x14c/0x174\n",
        "[  217.648234] [ T8752] ==================================================================\n",
    ];

    let report_lines = [
        "[  213.648253] [ T8752] BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174\n",
        "[  213.648262] [ T8752] Out-of-bounds write at XXXXXXXXXXXXXXXX (4096B left of kfence-#2):\n",
        "[  216.648270] [ T8752]  crash_write+0x14c/0x174\n",
    ];

    t.read_lines(&in_lines);
    assert!(t.parser.report_ready());
    assert_eq!("KFENCE", t.parser.report_type());
    assert_eq!(
        "BUG: KFENCE: out-of-bounds write in crash_write+0x14c/0x174",
        t.parser.report_title()
    );
    assert!(t.check_report(&report_lines));
}
