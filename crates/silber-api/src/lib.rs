//! Optional localhost-only Axum API foundation for SILBER.

use axum::{routing::get, Json, Router};
use serde::Serialize;
use silber_common::{SystemInfo, VERSION};
use std::net::SocketAddr;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct VersionResponse {
    pub name: &'static str,
    pub version: &'static str,
    pub platform: &'static str,
    pub arch: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn version() -> Json<VersionResponse> {
    let info = SystemInfo::current();
    Json(VersionResponse {
        name: "silber",
        version: VERSION,
        platform: info.platform.as_str(),
        arch: info.arch,
    })
}

/// Builds the Axum router with health and version endpoints.
pub fn router() -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/version", get(version))
}

/// Starts the API server on the configured loopback address.
pub async fn serve(addr: SocketAddr) -> silber_common::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_and_version_endpoints_return_ok() {
        let app = router();

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);

        let version_res = app
            .oneshot(
                Request::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(version_res.status(), StatusCode::OK);
    }
}
