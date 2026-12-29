use crate::counts::Counts;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode { Redact, Pseudo }

#[derive(Clone, Debug)]
pub struct RedactOptions {
    pub mode: Mode,
    pub salt: String,
    pub allow: Vec<String>,
}

impl Default for RedactOptions {
    fn default() -> Self { Self { mode: Mode::Redact, salt: "log-scrub".to_string(), allow: vec![] } }
}

pub struct Redactor {
    pub opts: RedactOptions,
    cache: HashMap<(String, String), String>,
}

impl Redactor {
    pub fn new(opts: RedactOptions) -> Self { Self { opts, cache: HashMap::new() } }

    pub fn redact(&mut self, input: &str) -> (String, Counts) {
        let mut s = input.to_string();
        let mut c = Counts::default();
        let (out, n) = self.replace_pem(&s); s = out; c.token += n;
        let (out, n) = self.replace_jwt(&s); s = out; c.jwt += n;
        let (out, n) = self.replace_aws_keys(&s); s = out; c.aws_key += n;
        let (out, n) = self.replace_slash_tokens(&s); s = out; c.token += n;
        let (out, n) = self.replace_credit_cards(&s); s = out; c.credit_card += n;
        let (out, n) = self.replace_emails(&s); s = out; c.email += n;
        let (out, n) = self.replace_ipv6(&s); s = out; c.ip += n;
        let (out, n) = self.replace_ipv4(&s); s = out; c.ip += n;
        let (out, n) = self.replace_mac(&s); s = out; c.mac += n;
        let (out, n) = self.replace_phones(&s); s = out; c.phone += n;
        (s, c)
    }

    fn allowed(&self, val: &str) -> bool {
        let low = val.to_lowercase();
        for a in &self.opts.allow {
            let al = a.trim().to_lowercase();
            if al.is_empty() { continue; }
            if low == al || low.ends_with(&al) { return true; }
        }
        false
    }

    fn placeholder(&mut self, category: &str, normalized: &str) -> String {
        match self.opts.mode {
            Mode::Redact => format!("[REDACTED_{}]", category),
            Mode::Pseudo => {
                let key = (category.to_string(), normalized.to_string());
                if let Some(t) = self.cache.get(&key) { return t.clone(); }
                let tok = pseudo_token(category, normalized, &self.opts.salt);
                self.cache.insert(key, tok.clone());
                tok
            }
        }
    }

    // ---------- PEM ----------
    fn replace_pem(&mut self, s: &str) -> (String, usize) {
        let mut out = String::with_capacity(s.len());
        let mut count = 0;
        let mut last = 0;
        let n = s.len();
        let mut i = 0;
        // work on char indices
        let chars: Vec<char> = s.chars().collect();
        let cn = chars.len();
        let mut byte_off = vec![0usize; cn + 1];
        for (idx, (b, _)) in s.char_indices().enumerate() { byte_off[idx] = b; }
        byte_off[cn] = s.len();
        // We'll scan by char index for "-----BEGIN"
        let mut ci = 0;
        while ci < cn {
            // check if at a begin marker
            let remaining: String = chars[ci..].iter().collect();
            if remaining.starts_with("-----BEGIN") && remaining.contains("PRIVATE KEY-----") {
                // find end marker position in chars
                let end_marker_rel = (ci..cn).position(|k| {
                    // check if substring from k starts with -----END
                    k + 5 <= cn && chars[k..k+5].iter().collect::<String>() == "-----E" // placeholder
                });
                // simpler: search string
                let s_from = &s[byte_off[ci]..];
                if let Some(end_rel_bytes) = s_from.find("-----END") {
                    let end_abs = byte_off[ci] + end_rel_bytes;
                    // find char index for end_abs
                    // find end of that line
                    let line_end = s[end_abs..].find('\n').map(|x| end_abs + x).unwrap_or(n);
                    // find char index corresponding
                    // convert byte pos to char index
                    let end_char_idx = s[..line_end].chars().count();
                    let block = &s[byte_off[ci]..line_end];
                    if block.contains("PRIVATE KEY-----") {
                        if !self.allowed(block) {
                            out.push_str(&s[byte_off[last]..byte_off[ci]]);
                            let tok = self.placeholder("TOKEN", block.trim());
                            out.push_str(&tok);
                            count += 1;
                        } else {
                            out.push_str(&s[byte_off[last]..byte_off[ci]]);
                            out.push_str(block);
                        }
                        last = end_char_idx;
                        ci = end_char_idx;
                        continue;
                    }
                }
            }
            ci += 1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- JWT ----------
    fn replace_jwt(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let jwt_char = |c: char| -> bool { c.is_ascii_alphanumeric() || c=='_' || c=='-' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if i+3 <= n {
                let seg: String = chars[i..i+3].iter().collect();
                if seg == "eyJ" {
                    let start=i;
                    let mut pos=i;
                    while pos < n && jwt_char(chars[pos]) { pos+=1; }
                    if pos < n && chars[pos]=='.' {
                        pos+=1;
                        let s2=pos;
                        while pos < n && jwt_char(chars[pos]) { pos+=1; }
                        if pos-s2 >= 10 && pos < n && chars[pos]=='.' {
                            pos+=1;
                            let s3=pos;
                            while pos < n && jwt_char(chars[pos]) { pos+=1; }
                            if pos-s3 >= 10 {
                                let prev_ok = start==0 || !jwt_char(chars[start-1]);
                                let next_ok = pos>=n || !jwt_char(chars[pos]);
                                if prev_ok && next_ok {
                                    let cand = &s[byte_off[start]..byte_off[pos]];
                                    if !self.allowed(cand) {
                                        out.push_str(&s[byte_off[last]..byte_off[start]]);
                                        let tok = self.placeholder("JWT", cand);
                                        out.push_str(&tok);
                                        count+=1;
                                        last=pos; i=pos; continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- AWS ----------
    fn replace_aws_keys(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let is_tc = |c: char| -> bool { c.is_ascii_alphanumeric() || c=='_' || c=='-' || c=='.' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if i+20 <= n {
                let seg: String = chars[i..i+4].iter().collect();
                if seg == "AKIA" {
                    let rest: String = chars[i+4..i+20].iter().collect();
                    if rest.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                        let prev_ok = i==0 || !is_tc(chars[i-1]);
                        let next_ok = i+20>=n || !is_tc(chars[i+20]);
                        if prev_ok && next_ok {
                            let cand = &s[byte_off[i]..byte_off[i+20]];
                            if !self.allowed(cand) {
                                out.push_str(&s[byte_off[last]..byte_off[i]]);
                                let tok = self.placeholder("AWS_KEY", cand);
                                out.push_str(&tok);
                                count+=1;
                                last=i+20; i=i+20; continue;
                            }
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- SLASH TOKENS (stripe, slack, google, prefixes, bearer, long runs) ----------
    fn replace_slash_tokens(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let is_tc = |c: char| -> bool { c.is_ascii_alphanumeric() || c=='_' || c=='-' || c=='.' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;

        // google api key AIza...
        while i < n {
            // check prefixes
            let prefixes = ["github_pat_", "ghp_", "gho_", "ghs_", "sk-", "sk_live_", "rk_live_", "pk_", "rk_", "xoxb-", "xoxp-", "xoxa-", "AIza"];
            let mut matched: Option<&str> = None;
            for p in &prefixes {
                if i + p.len() <= n {
                    let seg: String = chars[i..i+p.len()].iter().collect();
                    if seg == *p { matched = Some(p); break; }
                }
            }
            if let Some(p) = matched {
                // special google key length
                if p == "AIza" {
                    let start = i;
                    let mut pos = i + 4;
                    while pos < n && (chars[pos].is_ascii_alphanumeric() || chars[pos]=='_' || chars[pos]=='-') { pos += 1; }
                    if pos - start >= 39 {
                        let cand = &s[byte_off[start]..byte_off[pos]];
                        if !self.allowed(cand) {
                            let prev_ok = start==0 || !is_tc(chars[start-1]);
                            let next_ok = pos>=n || !is_tc(chars[pos]);
                            if prev_ok && next_ok {
                                out.push_str(&s[byte_off[last]..byte_off[start]]);
                                let tok = self.placeholder("TOKEN", cand);
                                out.push_str(&tok);
                                count+=1; last=pos; i=pos; continue;
                            }
                        }
                    }
                } else {
                    let start = i;
                    let mut pos = i + p.len();
                    while pos < n && is_tc(chars[pos]) { pos += 1; }
                    if pos - start >= p.len() + 8 {
                        let cand = &s[byte_off[start]..byte_off[pos]];
                        if !self.allowed(cand) {
                            let prev_ok = start==0 || !is_tc(chars[start-1]);
                            let next_ok = pos>=n || !is_tc(chars[pos]);
                            if prev_ok && next_ok {
                                out.push_str(&s[byte_off[last]..byte_off[start]]);
                                let tok = self.placeholder("TOKEN", cand);
                                out.push_str(&tok);
                                count+=1; last=pos; i=pos; continue;
                            }
                        }
                    }
                }
            }
            // stripe sk_live_ / rk_live_ may be caught by sk-/rk_ prefix above if followed; ensure sk_live_ full? already prefix list has sk_live_ before? order in array sk- before sk_live_, but we check array in order; sk- matches first at i if seg=="sk-"? For "sk_live_", seg at i first 3 chars "sk_"? Actually "sk_live_" starts "sk_" not "sk-". Wait stripe uses sk_live_ with underscore. Our prefix "sk-" uses hyphen. So add "sk_live_" and "rk_live_" separately; array includes them. But check order: "sk_live_" before "sk-"? In array I put "sk-" before "sk_live_". Need reorder: put longer first. Let's handle by checking longest first: we iterate array as given; if "sk-" check happens first and seg=="sk-" false for sk_live_ (since 4th char '_' vs '-'), so then continues to sk_live_. Fine.

            // Bearer
            if i + 7 <= n {
                let seg: String = chars[i..i+7].iter().collect();
                if seg.eq_ignore_ascii_case("bearer ") {
                    let start = i;
                    let mut pos = i + 7;
                    while pos < n && chars[pos] == ' ' { pos += 1; }
                    let tok_start = pos;
                    while pos < n && is_tc(chars[pos]) { pos += 1; }
                    if pos > tok_start && pos - tok_start >= 20 {
                        let cand = &s[byte_off[tok_start]..byte_off[pos]];
                        if !self.allowed(cand) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            out.push_str("Bearer ");
                            let t = self.placeholder("TOKEN", cand);
                            out.push_str(&t);
                            count += 1;
                            last = pos; i = pos; continue;
                        }
                    }
                }
            }
            // long token run >= 40
            if is_tc(chars[i]) {
                let start = i;
                let mut pos = i;
                while pos < n && is_tc(chars[pos]) { pos += 1; }
                if pos - start >= 40 {
                    let prev_ok = start==0 || !is_tc(chars[start-1]);
                    let next_ok = pos>=n || !is_tc(chars[pos]);
                    if prev_ok && next_ok {
                        let cand = &s[byte_off[start]..byte_off[pos]];
                        let all_lower_hex = cand.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) && cand.chars().any(|c| c.is_ascii_digit());
                        let git_sha = all_lower_hex && (cand.len()==40 || cand.len()==64);
                        if !git_sha && !self.allowed(cand) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            let t = self.placeholder("TOKEN", cand);
                            out.push_str(&t);
                            count += 1;
                            last = pos; i = pos; continue;
                        }
                    }
                }
            }
            i += 1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- CREDIT CARD ----------
    fn replace_credit_cards(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let cc_chars = |c: char| -> bool { c.is_ascii_digit() || c==' ' || c=='-' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if chars[i].is_ascii_digit() {
                let start=i;
                let mut pos=i;
                while pos < n && cc_chars(chars[pos]) { pos+=1; }
                let digits: String = chars[start..pos].iter().filter(|c| c.is_ascii_digit()).collect();
                let dcount = digits.len();
                if dcount >= 13 && dcount <= 19 && luhn(&digits) {
                    let prev_ok = start==0 || !chars[start-1].is_ascii_digit();
                    let next_ok = pos>=n || !chars[pos].is_ascii_digit();
                    if prev_ok && next_ok {
                        let cand = digits.clone();
                        if !self.allowed(&cand) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            let tok = self.placeholder("CC", &cand);
                            out.push_str(&tok);
                            count+=1; last=pos; i=pos; continue;
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- EMAIL ----------
    fn replace_emails(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if chars[i] == '@' {
                let mut left = i;
                while left > 0 {
                    let c = chars[left-1];
                    if c.is_alphanumeric() || "._%+-".contains(c) { left-=1; } else { break; }
                }
                let mut right = i+1;
                while right < n {
                    let c = chars[right];
                    if c.is_alphanumeric() || c=='.' || c=='-' { right+=1; } else { break; }
                }
                let domain: String = chars[i+1..right].iter().collect();
                let local: String = chars[left..i].iter().collect();
                if left < i && right > i+1 && domain.contains('.') && !local.is_empty() && local.chars().any(|c| c.is_ascii_alphanumeric()) {
                    let email = &s[byte_off[left]..byte_off[right]];
                    if !self.allowed(email) && !self.allowed(&domain) {
                        out.push_str(&s[byte_off[last]..byte_off[left]]);
                        let tok = self.placeholder("EMAIL", &email.to_lowercase());
                        out.push_str(&tok);
                        count+=1; last=right; i=right; continue;
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- IPv4 ----------
    fn replace_ipv4(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if chars[i].is_ascii_digit() {
                let start=i;
                let mut pos=i;
                let mut octets=Vec::new();
                let mut ok=true;
                for o in 0..4 {
                    if pos>=n || !chars[pos].is_ascii_digit() { ok=false; break; }
                    let dstart=pos;
                    while pos < n && chars[pos].is_ascii_digit() { pos+=1; }
                    let num_str: String = chars[dstart..pos].iter().collect();
                    if num_str.len()>1 && num_str.starts_with('0') { ok=false; break; }
                    let val: u32 = num_str.parse().unwrap_or(9999);
                    if val > 255 { ok=false; break; }
                    octets.push(val);
                    if o < 3 {
                        if pos>=n || chars[pos]!='.' { ok=false; break; }
                        pos+=1;
                    }
                }
                if ok && octets.len()==4 {
                    let prev_ok = start==0 || !(chars[start-1].is_ascii_digit() || chars[start-1]=='.');
                    let next_ok = pos>=n || !(chars[pos].is_ascii_digit() || chars[pos]=='.');
                    if prev_ok && next_ok {
                        let cand = &s[byte_off[start]..byte_off[pos]];
                        if !self.allowed(cand) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            let tok = self.placeholder("IP", cand);
                            out.push_str(&tok);
                            count+=1; last=pos; i=pos; continue;
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- IPv6 ----------
    fn replace_ipv6(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let is_v6_char = |c: char| -> bool { c.is_ascii_hexdigit() || c==':' || c=='.' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if is_v6_char(chars[i]) && chars[i] != '.' {
                let start=i;
                let mut pos=i;
                while pos < n && is_v6_char(chars[pos]) { pos+=1; }
                if pos-start >= 3 {
                    let cand: String = chars[start..pos].iter().collect();
                    if valid_ipv6(&cand) {
                        let prev_ok = start==0 || !is_v6_char(chars[start-1]);
                        let next_ok = pos>=n || !is_v6_char(chars[pos]);
                        if prev_ok && next_ok {
                            let full = &s[byte_off[start]..byte_off[pos]];
                            if !self.allowed(full) {
                                out.push_str(&s[byte_off[last]..byte_off[start]]);
                                let tok = self.placeholder("IP", &cand.to_lowercase());
                                out.push_str(&tok);
                                count+=1; last=pos; i=pos; continue;
                            }
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- MAC ----------
    fn replace_mac(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let is_mac_char = |c: char| -> bool { c.is_ascii_hexdigit() || c==':' || c=='-' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if chars[i].is_ascii_hexdigit() {
                let start=i;
                let mut pos=i;
                while pos < n && is_mac_char(chars[pos]) { pos+=1; }
                let cand: String = chars[start..pos].iter().collect();
                if valid_mac(&cand) {
                    let prev_ok = start==0 || !is_mac_char(chars[start-1]);
                    let next_ok = pos>=n || !is_mac_char(chars[pos]);
                    if prev_ok && next_ok {
                        let full = &s[byte_off[start]..byte_off[pos]];
                        if !self.allowed(full) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            let tok = self.placeholder("MAC", &cand.to_lowercase());
                            out.push_str(&tok);
                            count+=1; last=pos; i=pos; continue;
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }

    // ---------- PHONE ----------
    fn replace_phones(&mut self, s: &str) -> (String, usize) {
        let chars: Vec<char> = s.chars().collect();
        let n = chars.len();
        let mut byte_off = vec![0usize; n+1];
        for (idx,(b,_)) in s.char_indices().enumerate() { byte_off[idx]=b; }
        byte_off[n]=s.len();
        let phone_chars = |c: char| -> bool { c.is_ascii_digit() || c=='+' || c=='(' || c==')' || c=='-' || c==' ' || c=='.' };
        let mut out = String::with_capacity(s.len());
        let mut count=0; let mut i=0; let mut last=0;
        while i < n {
            if chars[i].is_ascii_digit() || chars[i]=='+' {
                let mut start=i;
                if start>0 && chars[start-1]=='(' && (start==1 || !chars[start-2].is_ascii_digit()) {
                    start -= 1;
                }
                let mut pos=i;
                while pos < n && phone_chars(chars[pos]) { pos+=1; }
                if pos < n && chars[pos]==')' && (pos+1>=n || !chars[pos+1].is_ascii_digit()) {
                    pos += 1;
                }
                while pos>start && chars[pos-1]==' ' { pos -= 1; }
                let digits = chars[start..pos].iter().filter(|c| c.is_ascii_digit()).count();
                if pos>start && digits>=7 && digits<=15 {
                    let prev_ok = start==0 || !chars[start-1].is_ascii_digit();
                    let next_ok = pos>=n || !chars[pos].is_ascii_digit();
                    if prev_ok && next_ok {
                        let cand: String = chars[start..pos].iter().collect();
                        let norm: String = cand.chars().filter(|c| c.is_ascii_digit()).collect();
                        let groups: Vec<&str> = cand.split(|c: char| c==' ' || c=='-').filter(|g| !g.is_empty()).collect();
                        let card_like = groups.len()==4 && groups.iter().all(|g| g.len()==4 && g.chars().all(|c| c.is_ascii_digit()));
                        let date_like = groups.len()==3 && groups[0].len()==4 && groups[1].len()==2 && groups[2].len()==2
                            && groups[1].chars().all(|c| c.is_ascii_digit()) && groups[2].chars().all(|c| c.is_ascii_digit())
                            && groups[1].parse::<u8>().map(|m| m>=1 && m<=12).unwrap_or(false)
                            && groups[2].parse::<u8>().map(|d| d>=1 && d<=31).unwrap_or(false);
                        let uuid_adjacent = start>0 && chars[start-1].is_ascii_alphanumeric();
                        let uuid_hyphen_start = start>=2 && chars[start-1]=='-' && chars[start-2].is_ascii_hexdigit();
                        let uuid_hyphen_end = pos+1<n && chars[pos]=='-' && chars[pos+1].is_ascii_hexdigit();
                        let ident_adjacent_end = pos < n && chars[pos].is_ascii_digit();
                        let alnum_adjacent_end = pos < n && chars[pos].is_ascii_alphanumeric();
                        let time_adjacent = pos < n && chars[pos]=='T' && pos+1<n && chars[pos+1].is_ascii_digit();
                        let colon_before = start > 0 && chars[start-1] == ':';
                        // card-fragment guard: skip if an adjacent 4-digit group suggests credit card context
                        let card_frag_before = start>4 && chars[start-1]==' ' && chars[start-2].is_ascii_digit() && chars[start-3].is_ascii_digit() && chars[start-4].is_ascii_digit() && chars[start-5].is_ascii_digit();
                        let card_frag_after = pos+5<n && chars[pos]==' ' && chars[pos+1].is_ascii_digit() && chars[pos+2].is_ascii_digit() && chars[pos+3].is_ascii_digit() && chars[pos+4].is_ascii_digit();
                        if !card_like && !date_like && !uuid_adjacent && !uuid_hyphen_start && !uuid_hyphen_end && !ident_adjacent_end && !alnum_adjacent_end && !time_adjacent && !colon_before && !card_frag_before && !card_frag_after && !self.allowed(&cand) && !self.allowed(&norm) {
                            out.push_str(&s[byte_off[last]..byte_off[start]]);
                            let tok = self.placeholder("PHONE", &norm);
                            out.push_str(&tok);
                            count+=1; last=pos; i=pos; continue;
                        }
                    }
                }
            }
            i+=1;
        }
        out.push_str(&s[byte_off[last]..]);
        (out, count)
    }
}

fn pseudo_token(category: &str, normalized: &str, salt: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in salt.as_bytes() { hash ^= *b as u64; hash = hash.wrapping_mul(0x100000001b3); }
    for b in category.as_bytes() { hash ^= *b as u64; hash = hash.wrapping_mul(0x100000001b3); }
    for b in normalized.as_bytes() { hash ^= *b as u64; hash = hash.wrapping_mul(0x100000001b3); }
    format!("{}_{}", category, &format!("{:016x}", hash)[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email() {
        let (r, c) = redact("contact alice@example.com please");
        assert!(r.contains("[REDACTED_EMAIL]"));
        assert_eq!(c.email, 1);
    }
    #[test]
    fn ipv4() { let (r,c)=redact("ip 192.168.1.10 ok"); assert!(r.contains("[REDACTED_IP]")); assert_eq!(c.ip,1); }
    #[test]
    fn ipv6() { let (r,c)=redact("addr 2001:db8::1 ok"); assert!(r.contains("[REDACTED_IP]")); assert_eq!(c.ip,1); }
    #[test]
    fn mac() { let (r,c)=redact("mac 00:1a:2b:3c:4d:5e ok"); assert!(r.contains("[REDACTED_MAC]")); assert_eq!(c.mac,1); }
    #[test]
    fn phone() { let (r,c)=redact("call +90 555 123 4567 now"); assert!(r.contains("[REDACTED_PHONE]")); assert_eq!(c.phone,1); }
    #[test]
    fn cc_luhn() { let (r,c)=redact("card 4111 1111 1111 1111"); assert!(r.contains("[REDACTED_CC]")); assert_eq!(c.credit_card,1); }
    #[test]
    fn cc_invalid() { let (r,c)=redact("num 4111 1111 1111 1112"); assert!(!r.contains("[REDACTED_CC]")); assert_eq!(c.credit_card,0); }
    #[test]
    fn aws() { let k = ["AKIA", "IOSFODNN7EXAMPLE"].concat(); let s = format!("key {}", k); let (r,c)=redact(&s); assert!(r.contains("[REDACTED_AWS_KEY]")); assert_eq!(c.aws_key,1); }
    #[test]
    fn jwt() { let k = ["eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0.", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"].concat(); let s = format!("tok {}", k); let (r,c)=redact(&s); assert!(r.contains("[REDACTED_JWT]")); assert_eq!(c.jwt,1); }
    #[test]
    fn token_ghp() { let k = ["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat(); let (r,c)=redact(&k); assert!(r.contains("[REDACTED_TOKEN]")); assert_eq!(c.token,1); }
    #[test]
    fn bearer() { let k = ["Authorization: Bearer ", "abcdefghijklmnopqrstuvwxyz0123456789"].concat(); let (r,c)=redact(&k); assert!(r.contains("Bearer [REDACTED_TOKEN]")); assert_eq!(c.token,1); }
    #[test]
    fn slack() { let k = ["xoxb-", "1234567890-abcdefghij"].concat(); let (r,c)=redact(&k); assert!(r.contains("[REDACTED_TOKEN]")); assert_eq!(c.token,1); }
    #[test]
    fn stripe() { let k = ["sk_live_", "TESTFIXTURE0123456789abcdef"].concat(); let (r,c)=redact(&k); assert!(r.contains("[REDACTED_TOKEN]")); assert_eq!(c.token,1); }
    #[test]
    fn google() { let k = ["AIza", "SyA1234567890abcdefghijklmnopqrstuvw"].concat(); let (r,c)=redact(&k); assert!(r.contains("[REDACTED_TOKEN]")); assert_eq!(c.token,1); }
    #[test]
    fn pem() { let k = ["-----BEGIN", " RSA PRIVATE KEY-----", "\nsecret\n", "-----END", " RSA PRIVATE KEY-----"].concat(); let (r,c)=redact(&k); assert!(r.contains("[REDACTED_TOKEN]")); assert!(c.token>=1); }
    #[test]
    fn pseudo_stability() {
        let opts = RedactOptions { mode: Mode::Pseudo, salt: "s".into(), allow: vec![] };
        let (r1,_) = redact_with("a@b.com a@b.com", opts.clone());
        // same token twice
        let toks: Vec<&str> = r1.split_whitespace().collect();
        assert_eq!(toks[0], toks[1]);
        // stable across calls with same salt
        let (r2,_) = redact_with("a@b.com", opts);
        assert!(r1.contains(&r2.trim()));
    }
    #[test]
    fn allowlist() {
        let opts = RedactOptions { mode: Mode::Redact, salt: "s".into(), allow: vec!["example.com".into()] };
        let (r,_) = redact_with("alice@example.com bob@other.com", opts);
        assert!(r.contains("alice@example.com"));
        assert!(r.contains("[REDACTED_EMAIL]"));
    }
    #[test]
    fn no_double_redaction() {
        let (r1,c1) = redact("email a@b.com ip 1.2.3.4");
        let (r2,c2) = redact(&r1);
        assert_eq!(c2.total(), 0);
        assert_eq!(r1, r2);
    }
    #[test]
    fn phone_trailing_space() {
        let (r,_) = redact("call +90 555 123 4567 now");
        assert_eq!(r, "call [REDACTED_PHONE] now");
    }
    #[test]
    fn phone_parens() {
        let (r,_) = redact("tr (0532) 123-4567");
        assert_eq!(r, "tr [REDACTED_PHONE]");
    }
    #[test]
    fn phone_no_sha() {
        let (r,_) = redact("sha 0123456789abcdef0123456789abcdef01234567");
        assert!(!r.contains("[REDACTED_PHONE]"));
    }
    #[test]
    fn phone_no_timestamp() {
        let (r,_) = redact("ts 2026-12-29T23:59:59.123+03:00");
        assert!(!r.contains("[REDACTED_PHONE]"));
    }
    #[test]
    fn phone_no_card_fragment() {
        let (r,_) = redact("invalid card 4111 1111 1111 1112");
        assert!(!r.contains("[REDACTED_PHONE]"));
    }
}

pub fn redact(input: &str) -> (String, Counts) {
    let mut r = Redactor::new(RedactOptions::default());
    r.redact(input)
}

pub fn redact_with(input: &str, opts: RedactOptions) -> (String, Counts) {
    let mut r = Redactor::new(opts);
    r.redact(input)
}

fn luhn(num: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for c in num.chars().rev() {
        if let Some(d) = c.to_digit(10) {
            let mut v = d;
            if double { v *= 2; if v > 9 { v -= 9; } }
            sum += v;
            double = !double;
        }
    }
    sum % 10 == 0
}

fn valid_ipv6(s: &str) -> bool {
    if !s.contains(':') { return false; }
    // count colons
    if s.matches(':').count() < 2 { return false; }
    // handle :: 
    let double = s.contains("::");
    if double && s.matches("::").count() > 1 { return false; }
    let (left, right) = if double {
        let parts: Vec<&str> = s.splitn(2, "::").collect();
        (parts[0], parts[1])
    } else {
        (s, "")
    };
    let left_parts: Vec<&str> = if left.is_empty() { vec![] } else { left.split(':').collect() };
    let right_parts: Vec<&str> = if right.is_empty() { vec![] } else { right.split(':').collect() };
    // validate each part
    let mut total = 0;
    for p in left_parts.iter().chain(right_parts.iter()) {
        if p.is_empty() { return false; } // no empty unless handled by ::
        // last part may be ipv4
        if p.contains('.') {
            // must be last part overall
            // parse ipv4
            let octs: Vec<&str> = p.split('.').collect();
            if octs.len() != 4 { return false; }
            for o in octs {
                if o.is_empty() || o.len() > 3 { return false; }
                if o.parse::<u8>().is_err() { return false; }
            }
            total += 2;
        } else {
            if p.len() > 4 || p.is_empty() { return false; }
            if !p.chars().all(|c| c.is_ascii_hexdigit()) { return false; }
            total += 1;
        }
    }
    if double {
        total <= 8
    } else {
        total == 8
    }
}

fn valid_mac(s: &str) -> bool {
    let sep = if s.contains(':') { ':' } else if s.contains('-') { '-' } else { return false; };
    if s.contains(':') && s.contains('-') { return false; }
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 { return false; }
    for p in parts {
        if p.len() != 2 { return false; }
        if !p.chars().all(|c| c.is_ascii_hexdigit()) { return false; }
    }
    true
}
