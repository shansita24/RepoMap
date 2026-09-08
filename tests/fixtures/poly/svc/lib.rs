use std::collections::HashMap;

pub struct Cache {
    map: HashMap<String, String>,
}

pub trait Store {
    fn get(&self, k: &str) -> Option<String>;
}

impl Cache {
    pub fn new() -> Self {
        Cache { map: HashMap::new() }
    }

    pub fn lookup(&self, k: &str) -> Option<String> {
        self.map.get(k).cloned()
    }
}

pub fn run() {
    let c = Cache::new();
    c.lookup("x");
}
