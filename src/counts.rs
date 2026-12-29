use std::collections::BTreeMap;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub email: usize,
    pub ip: usize,
    pub phone: usize,
    pub credit_card: usize,
    pub aws_key: usize,
    pub token: usize,
    pub jwt: usize,
    pub mac: usize,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.email + self.ip + self.phone + self.credit_card + self.aws_key + self.token + self.jwt + self.mac
    }
    pub fn add(&mut self, other: &Counts) {
        self.email += other.email;
        self.ip += other.ip;
        self.phone += other.phone;
        self.credit_card += other.credit_card;
        self.aws_key += other.aws_key;
        self.token += other.token;
        self.jwt += other.jwt;
        self.mac += other.mac;
    }
    pub fn to_map(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        m.insert("EMAIL", self.email);
        m.insert("IP", self.ip);
        m.insert("PHONE", self.phone);
        m.insert("CREDIT_CARD", self.credit_card);
        m.insert("AWS_KEY", self.aws_key);
        m.insert("TOKEN", self.token);
        m.insert("JWT", self.jwt);
        m.insert("MAC", self.mac);
        m
    }
}