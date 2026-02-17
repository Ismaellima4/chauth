use axum::{Json, extract::State};
use jsonwebtoken::{Header, encode};

use crate::{
    AppState,
    auth::{AuthBody, AuthError, AuthPayload},
    claims::Claims,
};

pub async fn protected(claims: Claims) -> Result<String, AuthError> {
    Ok(format!(
        "Welcome to the protected area :)\nYour data:\n{}, {}",
        claims.client_id, claims.exp
    ))
}

pub async fn authorize(
    State(app_state): State<AppState>,
    Json(payload): Json<AuthPayload>,
) -> Result<Json<AuthBody>, AuthError> {
    if payload.client_secret.is_empty() {
        return Err(AuthError::MissingCredentials);
    }
    let user = {
        let data = app_state.db.lock().await;
        data.get(&payload.client_id).cloned()
    };

    let user = user.ok_or(AuthError::UserNotFound)?;

    if !user.authorize(&payload.client_secret) {
        return Err(AuthError::WrongCredentials);
    }

    let claims = Claims::new(user.id);
    let token = encode(&Header::default(), &claims, &app_state.keys.encoding)
        .map_err(|_| AuthError::TokenCreation)?;

    Ok(Json(AuthBody::new(token)))
}
