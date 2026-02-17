#[derive(Debug, Clone)]
pub struct User {
    pub id: u32,
    pub secret: String,
}

impl User {
    pub fn new(id: u32, secret: String) -> Self {
        Self { id, secret }
    }

    pub fn authorize(&self, client_secret: &str) -> bool {
        self.secret == client_secret
    }
}
