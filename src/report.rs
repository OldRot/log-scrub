use crate::counts::Counts;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct FileReport {
    pub path: String,
    pub lines_changed: usize,
    pub counts: Counts,
}

#[derive(Default)]
pub struct Report {
    pub files_scanned: usize,
    pub files_changed: usize,
    pub lines_changed: usize,
    pub counts: Counts,
    pub files: Vec<FileReport>,
}

impl Report {
    pub fn add_file(&mut self, fr: FileReport) {
        self.files_scanned += 1;
        if fr.lines_changed > 0 || fr.counts.total() > 0 {
            self.files_changed += 1;
        }
        self.lines_changed += fr.lines_changed;
        self.counts.add(&fr.counts);
        self.files.push(fr);
    }

    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"files_scanned\": {},\n", self.files_scanned));
        s.push_str(&format!("  \"files_changed\": {},\n", self.files_changed));
        s.push_str(&format!("  \"lines_changed\": {},\n", self.lines_changed));
        s.push_str("  \"counts\": {\n");
        let m = self.counts.to_map();
        let entries: Vec<_> = m.iter().collect();
        for (idx, (k, v)) in entries.iter().enumerate() {
            s.push_str(&format!("    \"{}\": {}", k, v));
            if idx + 1 < entries.len() { s.push(','); }
            s.push('\n');
        }
        s.push_str("  },\n");
        s.push_str("  \"files\": [\n");
        for (fi, f) in self.files.iter().enumerate() {
            s.push_str("    {\n");
            s.push_str(&format!("      \"path\": \"{}\",\n", json_escape(&f.path)));
            s.push_str(&format!("      \"lines_changed\": {},\n", f.lines_changed));
            s.push_str("      \"counts\": {\n");
            let fm = f.counts.to_map();
            let fentries: Vec<_> = fm.iter().collect();
            for (idx, (k, v)) in fentries.iter().enumerate() {
                s.push_str(&format!("        \"{}\": {}", k, v));
                if idx + 1 < fentries.len() { s.push(','); }
                s.push('\n');
            }
            s.push_str("      }\n");
            s.push_str("    }");
            if fi + 1 < self.files.len() { s.push(','); }
            s.push('\n');
        }
        s.push_str("  ]\n");
        s.push_str("}\n");
        s
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// keep BTreeMap import used
#[allow(dead_code)]
fn _use_btmap(_m: BTreeMap<&'static str, usize>) {}
