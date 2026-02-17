use axum::{
    RequestPartsExt,
    extract::{FromRef, FromRequestParts},
};
use axum_extra::{
    TypedHeader,
    headers::{Authorization, authorization::Bearer},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Validation, decode};
use serde::{Deserialize, Serialize};

use crate::{AppState, auth::AuthError};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Claims {
    pub client_id: u32,
    pub exp: usize,
}

impl Claims {
    pub fn new(client_id: u32) -> Self {
        Self {
            client_id,
            exp: (Utc::now() + Duration::minutes(15)).timestamp() as usize,
        }
    }
}

impl<S> FromRequestParts<S> for Claims
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) = parts
            .extract::<TypedHeader<Authorization<Bearer>>>()
            .await
            .map_err(|_| AuthError::InvalidToken)?;

        let app_state = AppState::from_ref(state);

        let token_data = decode::<Claims>(
            bearer.token(),
            &app_state.keys.decoding,
            &Validation::default(),
        )
        .map_err(|_| AuthError::InvalidToken)?;

        Ok(token_data.claims)
    }
}
