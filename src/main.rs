use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    routing::{get, post},
};
use tokio::sync::Mutex;

use crate::{
    handlers::{authorize, protected},
    keys::Keys,
    user::User,
};

mod auth;
mod claims;
mod handlers;
mod keys;
mod user;

#[derive(Clone, Debug)]
pub struct AppState {
    pub db: DB,
    pub keys: Arc<Keys>,
}

pub type DB = Arc<Mutex<HashMap<u32, User>>>;

#[tokio::main]
async fn main() {
    let secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be set");
    let keys = Keys::new(secret.as_bytes());

    let in_memory_db = HashMap::from([(1, User::new(1, String::from("password_secret")))]);
    let state = AppState {
        db: Arc::new(Mutex::new(in_memory_db)),
        keys: Arc::new(keys),
    };

    let app = Router::new()
        .route("/protected", get(protected))
        .route("/authorize", post(authorize))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();

    axum::serve(listener, app).await.unwrap();
}
